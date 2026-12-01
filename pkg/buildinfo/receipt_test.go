// SPDX-License-Identifier: AGPL-3.0-or-later

package buildinfo

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withReceiptPath(t *testing.T) string {
	t.Helper()
	saved := receiptPath
	receiptPath = filepath.Join(t.TempDir(), "receipt.json")
	t.Cleanup(func() { receiptPath = saved })
	return receiptPath
}

func writeReceiptFile(t *testing.T, path, body string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o644); err != nil {
		t.Fatalf("write temporary receipt: %v", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatalf("replace receipt atomically: %v", err)
	}
}

func TestReadReceiptRejectsMissingCorruptOrInvalidCommit(t *testing.T) {
	path := withReceiptPath(t)
	for name, body := range map[string]string{
		"missing commit":     `{"deployed_at":"2026-08-28T12:00:00Z"}`,
		"abbreviated commit": `{"commit":"278f03e2","deployed_at":"2026-08-28T12:00:00Z"}`,
		"non-hex commit":     `{"commit":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz","deployed_at":"2026-08-28T12:00:00Z"}`,
		"corrupt JSON":       `{not json`,
	} {
		t.Run(name, func(t *testing.T) {
			writeReceiptFile(t, path, body)
			if _, ok := readReceipt(); ok {
				t.Fatal("readReceipt() accepted an invalid deployment receipt")
			}
		})
	}
}

func TestReadReceiptMissingFileFallsBack(t *testing.T) {
	withReceiptPath(t)
	if _, ok := readReceipt(); ok {
		t.Fatal("readReceipt() accepted a nonexistent deployment receipt")
	}
}

func TestEffectiveValuesPreferValidReceiptOverLegacyFallback(t *testing.T) {
	saveAndRestore(t)
	path := withReceiptPath(t)
	Commit = "1be2df2874a4eb4a1b0ada18f8d0d7e5a5828514"
	BuildDate = "2026-08-17T05:06:57Z"
	writeReceiptFile(t, path, `{"commit":"278f03e2cf30e0b4381e690ad83239a622cce405","deployed_at":"2026-08-28T12:00:00Z"}`)

	commit, buildDate := EffectiveIdentity()
	if got := commit; got != "278f03e2cf30e0b4381e690ad83239a622cce405" {
		t.Fatalf("EffectiveCommit() = %q", got)
	}
	if buildDate != "2026-08-28T12:00:00Z" {
		t.Fatalf("EffectiveIdentity() build date = %q", buildDate)
	}
}

func TestEffectiveValuesFallBackForInvalidReceipt(t *testing.T) {
	saveAndRestore(t)
	path := withReceiptPath(t)
	Commit = "1be2df2874a4eb4a1b0ada18f8d0d7e5a5828514"
	BuildDate = "2026-08-17T05:06:57Z"
	writeReceiptFile(t, path, `{not json`)

	commit, buildDate := EffectiveIdentity()
	if got := commit; got != Commit {
		t.Fatalf("EffectiveCommit() = %q, want legacy fallback", got)
	}
	if buildDate != BuildDate {
		t.Fatalf("EffectiveIdentity() build date = %q, want legacy fallback", buildDate)
	}
}

func TestHandlerObservesReceiptWrittenAfterRegistration(t *testing.T) {
	saveAndRestore(t)
	path := withReceiptPath(t)
	Version = "0.472.2"
	Commit = "1be2df2874a4eb4a1b0ada18f8d0d7e5a5828514"
	BuildDate = "2026-08-17T05:06:57Z"
	handler := Handler("relay")

	writeReceiptFile(t, path, `{"commit":"278f03e2cf30e0b4381e690ad83239a622cce405","deployed_at":"2026-08-28T12:00:00Z"}`)
	recorder := httptest.NewRecorder()
	handler(recorder, httptest.NewRequest(http.MethodGet, "/version", nil))

	body := recorder.Body.String()
	if !strings.Contains(body, `"commit":"278f03e2cf30e0b4381e690ad83239a622cce405"`) {
		t.Fatalf("response %s did not use the live deployment receipt", body)
	}
	if !strings.Contains(body, `"build_date":"2026-08-28T12:00:00Z"`) {
		t.Fatalf("response %s did not use the live deployment timestamp", body)
	}
}

func TestHandlerObservesAtomicReceiptReplacement(t *testing.T) {
	saveAndRestore(t)
	path := withReceiptPath(t)
	handler := Handler("relay")
	writeReceiptFile(t, path, `{"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","deployed_at":"2026-08-28T12:00:00Z"}`)

	first := httptest.NewRecorder()
	handler(first, httptest.NewRequest(http.MethodGet, "/version", nil))
	writeReceiptFile(t, path, `{"commit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","deployed_at":"2026-08-28T12:01:00Z"}`)
	second := httptest.NewRecorder()
	handler(second, httptest.NewRequest(http.MethodGet, "/version", nil))

	if !strings.Contains(first.Body.String(), `"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`) {
		t.Fatalf("first response = %s", first.Body.String())
	}
	if !strings.Contains(second.Body.String(), `"commit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"`) {
		t.Fatalf("second response = %s", second.Body.String())
	}
}

func TestAppReleaseIdentityStaysFixedAfterHostReceiptChanges(t *testing.T) {
	saveAndRestore(t)
	path := withReceiptPath(t)
	saved := appReleaseIdentity
	t.Cleanup(func() { appReleaseIdentity = saved })
	appSHA := "cccccccccccccccccccccccccccccccccccccccc"
	t.Setenv("COMAIL_RELEASE_IDENTITY", appSHA+"-0123456789abcdef")
	appReleaseIdentity = releaseIdentityFromEnvironment()
	BuildDate = "2026-09-24T00:00:00Z"
	t.Setenv("COMAIL_RELEASE_IDENTITY", "dddddddddddddddddddddddddddddddddddddddd-0123456789abcdef")
	writeReceiptFile(t, path, `{"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","deployed_at":"2026-09-24T01:00:00Z"}`)
	firstCommit, firstDate := EffectiveIdentity()
	writeReceiptFile(t, path, `{"commit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","deployed_at":"2026-09-24T02:00:00Z"}`)
	secondCommit, secondDate := EffectiveIdentity()
	if firstCommit != appSHA || secondCommit != appSHA || firstDate != BuildDate || secondDate != BuildDate {
		t.Fatalf("app identity changed with host receipt: first=(%q,%q) second=(%q,%q)", firstCommit, firstDate, secondCommit, secondDate)
	}
	recorder := httptest.NewRecorder()
	Handler("relay")(recorder, httptest.NewRequest(http.MethodGet, "/version", nil))
	if got := recorder.Header().Get("X-Comail-App-Release"); got != appSHA+"-0123456789abcdef" {
		t.Fatalf("app release response identity = %q", got)
	}
}

func TestVersionHandlerUsesReleaseTagAndBuildMetadata(t *testing.T) {
	saveAndRestore(t)
	saved := appReleaseIdentity
	t.Cleanup(func() { appReleaseIdentity = saved })
	t.Setenv("COMAIL_RELEASE_IDENTITY", "v1.2.3")
	appReleaseIdentity = releaseIdentityFromEnvironment()
	Commit = strings.Repeat("c", 40)
	BuildDate = "2026-09-24T00:00:00Z"
	writeReceiptFile(t, receiptPath, `{"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","deployed_at":"2026-09-24T01:00:00Z"}`)

	recorder := httptest.NewRecorder()
	Handler("relay")(recorder, httptest.NewRequest(http.MethodGet, "/version", nil))
	if got := recorder.Header().Get("X-Comail-App-Release"); got != "v1.2.3" {
		t.Fatalf("app release response identity = %q, want v1.2.3", got)
	}
	for _, field := range []string{`"commit":"` + Commit + `"`, `"build_date":"` + BuildDate + `"`} {
		if !strings.Contains(recorder.Body.String(), field) {
			t.Fatalf("response %s did not include %s", recorder.Body, field)
		}
	}
}
