// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestRunCorruptLedgerStopsPreview(t *testing.T) {
	env := baseEnv(t)
	if err := os.WriteFile(filepath.Join(env["EUWARM_STATE_DIR"], stateFilename), []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := run(envMap(env), day0()); code == 0 {
		t.Fatal("corrupt history must stop the warmer, including previews")
	}
}

func TestDeliveryReservesHistoryAndExcludesConcurrentRuns(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DRY_RUN"] = "false"
	dir := env["EUWARM_STATE_DIR"]
	calls := 0
	deliver := func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
		calls++
		state := mustLoadState(t, dir)
		if !state.Pending || state.TotalSent != 1 || state.LastSentUnix != day0().Unix() {
			t.Fatalf("delivery began without a persisted reservation: %+v", state)
		}
		if code := runWithDelivery(envMap(env), day0(), func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
			t.Fatal("concurrent invocation reached delivery")
			return relay.WarmupDeliveryResult{}
		}); code == 0 {
			t.Fatal("concurrent invocation must fail")
		}
		return relay.WarmupDeliveryResult{Status: "sent"}
	}
	if code := runWithDelivery(envMap(env), day0(), deliver); code != 0 {
		t.Fatalf("delivery exit %d", code)
	}
	state := mustLoadState(t, dir)
	if calls != 1 || state.Pending || state.LastSuccessUnix != day0().Unix() || state.TotalSent != 1 {
		t.Fatalf("accepted delivery not recorded: calls=%d state=%+v", calls, state)
	}
}

func TestDeliveryFailuresPauseUntilExplicitResume(t *testing.T) {
	for _, status := range []string{"bounced", relay.DeliveryStatusProviderBlocked, relay.DeliveryStatusProviderHeld, relay.DeliveryStatusUndeliverable, "unexpected"} {
		t.Run(status, func(t *testing.T) {
			env := baseEnv(t)
			env["EUWARM_DRY_RUN"] = "false"
			calls := 0
			deliver := func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
				calls++
				return relay.WarmupDeliveryResult{Status: status}
			}
			if code := runWithDelivery(envMap(env), day0(), deliver); code == 0 {
				t.Fatal("hard failure must pause with a failed exit")
			}
			if code := runWithDelivery(envMap(env), day0().Add(24*time.Hour), deliver); code == 0 || calls != 1 {
				t.Fatalf("paused warmer retried: code=%d calls=%d", code, calls)
			}
			if code := resumeWarmer(envMap(env), day0()); code != 0 {
				t.Fatalf("resume exit %d", code)
			}
			state := mustLoadState(t, env["EUWARM_STATE_DIR"])
			if state.TotalSent != 1 || state.LastSentUnix != day0().Unix() || state.PauseReason != "" || state.Pending {
				t.Fatalf("resume erased history or retained pause: %+v", state)
			}
			if code := runWithDelivery(envMap(env), day0(), deliver); code != 0 || calls != 1 {
				t.Fatalf("resume bypassed daily cap: code=%d calls=%d", code, calls)
			}
		})
	}
}

func TestRepeatedDeferralsAreCountedAndPause(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DRY_RUN"] = "false"
	env["EUWARM_RECIPIENTS"] = "first@example.com,second@example.com,third@example.com"
	var recipients []string
	deliver := func(_ context.Context, _, _, recipient string, _ []byte) relay.WarmupDeliveryResult {
		recipients = append(recipients, recipient)
		return relay.WarmupDeliveryResult{Status: "deferred"}
	}
	for day := 0; day < 3; day++ {
		code := runWithDelivery(envMap(env), day0().Add(time.Duration(day)*24*time.Hour), deliver)
		if (code != 0) != (day == 2) {
			t.Fatalf("deferral %d exit %d", day+1, code)
		}
	}
	state := mustLoadState(t, env["EUWARM_STATE_DIR"])
	if state.TotalSent != 3 || state.ConsecutiveDeferrals != 3 || state.PauseReason != "repeated_deferrals" || state.LastSuccessUnix != 0 {
		t.Fatalf("deferrals lost or not paused: %+v", state)
	}
	if strings.Join(recipients, ",") != "first@example.com,second@example.com,third@example.com" {
		t.Fatalf("deferred recipient starved the rotation: %v", recipients)
	}
}

func TestUnresolvedDeliveryAndLostHistoryNeverRetry(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{false: "unresolved", true: "missing"}[missing], func(t *testing.T) {
			env := baseEnv(t)
			env["EUWARM_DRY_RUN"] = "false"
			dir := env["EUWARM_STATE_DIR"]
			lock, _, err := lockState(dir, false)
			if err != nil {
				t.Fatal(err)
			}
			if err := lock.Close(); err != nil {
				t.Fatal(err)
			}
			if missing {
				if err := os.WriteFile(filepath.Join(dir, "warmup-state.lock"), []byte("initialized\n"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := saveState(dir, warmState{Pending: true, TotalSent: 1, LastSentUnix: day0().Unix()}); err != nil {
					t.Fatal(err)
				}
			}
			if code := runWithDelivery(envMap(env), day0().Add(48*time.Hour), func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
				t.Fatal("unsafe history reached delivery")
				return relay.WarmupDeliveryResult{}
			}); code == 0 {
				t.Fatal("unsafe history must fail")
			}
		})
	}
}

func TestUnwritableHistoryStopsBeforeDelivery(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DRY_RUN"] = "false"
	dir := env["EUWARM_STATE_DIR"]
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	if code := runWithDelivery(envMap(env), day0(), func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
		t.Fatal("unwritable history reached delivery")
		return relay.WarmupDeliveryResult{}
	}); code == 0 {
		t.Fatal("unwritable history must fail")
	}
}

func TestFailedResultSaveLeavesDeliveryUnresolved(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DRY_RUN"] = "false"
	dir := env["EUWARM_STATE_DIR"]
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	if code := runWithDelivery(envMap(env), day0(), func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
		if err := os.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		return relay.WarmupDeliveryResult{Status: "sent"}
	}); code == 0 {
		t.Fatal("failure to save result must fail")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if state := mustLoadState(t, dir); !state.Pending || state.TotalSent != 1 {
		t.Fatalf("lost unresolved attempt: %+v", state)
	}
	if code := runWithDelivery(envMap(env), day0().Add(48*time.Hour), func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
		t.Fatal("unknown delivery outcome was retried")
		return relay.WarmupDeliveryResult{}
	}); code == 0 {
		t.Fatal("unresolved outcome must fail")
	}
}

func TestRunInvalidLedgerStopsPreview(t *testing.T) {
	env := baseEnv(t)
	if err := os.WriteFile(filepath.Join(env["EUWARM_STATE_DIR"], stateFilename), []byte(`{"last_sent_unix":0,"sent_today":-1,"day_start_unix":0,"total_sent":0}`), 0600); err != nil {
		t.Fatal(err)
	}
	if code := run(envMap(env), day0()); code == 0 {
		t.Fatal("invalid counters must stop the warmer")
	}
}

func TestNullSafetyFieldsStopPreview(t *testing.T) {
	for _, field := range []string{"pending", "pause_reason", "last_success_unix", "ramp_start_unix", "consecutive_deferrals"} {
		t.Run(field, func(t *testing.T) {
			env := baseEnv(t)
			ledger := `{"last_sent_unix":0,"sent_today":0,"day_start_unix":0,"total_sent":0,"` + field + `":null}`
			if err := os.WriteFile(filepath.Join(env["EUWARM_STATE_DIR"], stateFilename), []byte(ledger), 0600); err != nil {
				t.Fatal(err)
			}
			if code := run(envMap(env), day0()); code == 0 {
				t.Fatal("null safety field must not silently clear a pause or history")
			}
		})
	}
}

func TestRunLongIdleRestartsRampWithoutChangingPreviewState(t *testing.T) {
	env := baseEnv(t)
	now := day0().AddDate(0, 0, 104)
	seed := warmState{LastSentUnix: now.AddDate(0, 0, -64).Unix(), DayStartUnix: now.AddDate(0, 0, -64).Truncate(24 * time.Hour).Unix(), SentToday: 2, TotalSent: 77}
	if err := saveState(env["EUWARM_STATE_DIR"], seed); err != nil {
		t.Fatal(err)
	}
	out := captureLog(t, func() {
		if code := run(envMap(env), now); code != 0 {
			t.Fatalf("preview exit %d", code)
		}
	})
	if !strings.Contains(out, "max_today=1 ") {
		t.Fatalf("long-idle restart must start at one attempt per day: %s", out)
	}
	if got := mustLoadState(t, env["EUWARM_STATE_DIR"]); got != seed {
		t.Fatalf("preview changed history: %+v", got)
	}
}

func TestInterruptedFirstStartCanRetry(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DRY_RUN"] = "false"
	dir := env["EUWARM_STATE_DIR"]
	// A kill or pre-reservation failure leaves only the file used for locking.
	if err := os.WriteFile(filepath.Join(dir, "warmup-state.lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if code := runWithDelivery(envMap(env), day0(), func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
		calls++
		return relay.WarmupDeliveryResult{Status: "sent"}
	}); code != 0 || calls != 1 {
		t.Fatalf("interrupted initialization cannot retry: code=%d calls=%d", code, calls)
	}
}

func TestResumeInitializesInterruptedFirstStartWithoutSending(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DRY_RUN"] = "false"
	dir := env["EUWARM_STATE_DIR"]
	if err := os.WriteFile(filepath.Join(dir, "warmup-state.lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if code := resumeWarmer(envMap(env), day0()); code != 0 {
		t.Fatalf("resume cannot repair interrupted initialization: code=%d", code)
	}
	b, err := os.ReadFile(filepath.Join(dir, stateFilename))
	if err != nil || len(b) == 0 {
		t.Fatalf("resume did not initialize a ledger: %q %v", b, err)
	}
	if s := mustLoadState(t, dir); s != (warmState{}) {
		t.Fatalf("resume recorded an attempt: %+v", s)
	}
}

func TestLostInitializedHistoryStopsLivePreviewAndResume(t *testing.T) {
	for _, dry := range []string{"false", "true"} {
		for _, resume := range []bool{false, true} {
			t.Run(dry+map[bool]string{false: "/run", true: "/resume"}[resume], func(t *testing.T) {
				env := baseEnv(t)
				env["EUWARM_DRY_RUN"] = "false"
				dir := env["EUWARM_STATE_DIR"]
				if code := runWithDelivery(envMap(env), day0(), func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
					return relay.WarmupDeliveryResult{Status: "sent"}
				}); code != 0 {
					t.Fatalf("initial run exit %d", code)
				}
				if err := os.Remove(filepath.Join(dir, stateFilename)); err != nil {
					t.Fatal(err)
				}
				env["EUWARM_DRY_RUN"] = dry
				code := 0
				if resume {
					code = resumeWarmer(envMap(env), day0().Add(48*time.Hour))
				} else {
					code = runWithDelivery(envMap(env), day0().Add(48*time.Hour), func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
						t.Fatal("missing initialized history reached delivery")
						return relay.WarmupDeliveryResult{}
					})
				}
				if code != 5 {
					t.Fatalf("missing initialized history must fail: code=%d", code)
				}
			})
		}
	}
}

func TestFirstReservationWriteFailureCanRetry(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DRY_RUN"] = "false"
	dir := env["EUWARM_STATE_DIR"]
	lock, _, err := lockState(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	calls := 0
	deliver := func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
		calls++
		return relay.WarmupDeliveryResult{Status: "sent"}
	}
	if code := runWithDelivery(envMap(env), day0(), deliver); code != 5 || calls != 0 {
		t.Fatalf("failed reservation reached delivery: code=%d calls=%d", code, calls)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if code := runWithDelivery(envMap(env), day0(), deliver); code != 0 || calls != 1 {
		t.Fatalf("repaired reservation cannot retry: code=%d calls=%d", code, calls)
	}
}

func TestFirstMessageBuildFailureCanRetry(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DRY_RUN"] = "false"
	env["EUWARM_REPLY_TO"] = "operator@example.com\r\nInjected: header"
	calls := 0
	deliver := func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
		calls++
		return relay.WarmupDeliveryResult{Status: "sent"}
	}
	if code := runWithDelivery(envMap(env), day0(), deliver); code != 4 || calls != 0 {
		t.Fatalf("invalid message reached delivery: code=%d calls=%d", code, calls)
	}
	delete(env, "EUWARM_REPLY_TO")
	if code := runWithDelivery(envMap(env), day0(), deliver); code != 0 || calls != 1 {
		t.Fatalf("repaired message cannot retry: code=%d calls=%d", code, calls)
	}
}

func TestPreviewDoesNotInitializeHistory(t *testing.T) {
	for _, marker := range []bool{false, true} {
		for _, resume := range []bool{false, true} {
			t.Run(map[bool]string{false: "new", true: "interrupted"}[marker]+map[bool]string{false: "/run", true: "/resume"}[resume], func(t *testing.T) {
				env := baseEnv(t)
				dir := filepath.Join(env["EUWARM_STATE_DIR"], "history")
				env["EUWARM_STATE_DIR"] = dir
				path := filepath.Join(dir, "warmup-state.lock")
				if marker {
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				code := 0
				if resume {
					code = resumeWarmer(envMap(env), day0())
				} else {
					code = run(envMap(env), day0())
				}
				if code != 0 {
					t.Fatalf("preview exit %d", code)
				}
				if _, err := os.Stat(filepath.Join(dir, stateFilename)); !os.IsNotExist(err) {
					t.Fatalf("preview initialized history: %v", err)
				}
				if marker {
					b, err := os.ReadFile(path)
					if err != nil || len(b) != 0 {
						t.Fatalf("preview changed marker: %q %v", b, err)
					}
				} else if _, err := os.Stat(dir); !os.IsNotExist(err) {
					t.Fatalf("preview created state directory: %v", err)
				}
			})
		}
	}
}

func TestLegacyLedgerIsMarkedBeforeIneligibleRunReturns(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DRY_RUN"] = "false"
	dir := env["EUWARM_STATE_DIR"]
	state := recordSend(warmState{}, day0())
	if err := saveState(dir, state); err != nil {
		t.Fatal(err)
	}
	if code := runWithDelivery(envMap(env), day0(), func(context.Context, string, string, string, []byte) relay.WarmupDeliveryResult {
		t.Fatal("ineligible run reached delivery")
		return relay.WarmupDeliveryResult{}
	}); code != 0 {
		t.Fatalf("ineligible run exit %d", code)
	}
	if err := os.Remove(filepath.Join(dir, stateFilename)); err != nil {
		t.Fatal(err)
	}
	if code := run(envMap(env), day0()); code != 5 {
		t.Fatalf("lost legacy history treated as new: code=%d", code)
	}
}
