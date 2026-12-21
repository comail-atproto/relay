// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admincontrol"
	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func reportingServiceFixture(t *testing.T) (*memberBounceReporting, *sendAPITestRig) {
	t.Helper()
	rig := newSendAPITestRig(t)
	features := featureflags.Features{}
	featureflags.Init(features)
	t.Cleanup(func() { featureflags.Init(nil) })
	if err := relaystoretest.VerifyMemberEmail(t.Context(), rig.store, rig.did); err != nil {
		t.Fatal(err)
	}
	endpoint := &relaystore.InboundWebhookEndpoint{OwnerDID: rig.did, URL: "https://application.example.test/mail?token=private-test-value#private", PayloadMode: relaystore.InboundPayloadModeForm}
	id, _, err := rig.store.CreateInboundWebhookEndpoint(t.Context(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relaystoretest.CreateInboundRoute(t.Context(), rig.store, &relaystore.InboundRoute{OwnerDID: rig.did, MatchDomain: rig.domain, MatchLocalpart: "*", WebhookEndpointID: id}); err != nil {
		t.Fatal(err)
	}
	service := newMemberBounceReporting(rig.store, t.TempDir(), features)
	zero := 0
	if err := featureflags.WriteSingleOverride(service.overridesPath, featureflags.ApplicationBounces, featureflags.Override{Rollout: &zero}); err != nil {
		t.Fatal(err)
	}
	applyOverridesNow(service.overridesPath)
	now := time.Now().UTC()
	service.limiter.clock = func() time.Time { now = now.Add(time.Second); return now }
	return service, rig
}

func TestMemberBounceReporting_OptInAndFinalOptOut(t *testing.T) {
	service, rig := reportingServiceFixture(t)
	state, err := service.GetBounceReporting(t.Context(), rig.did)
	if err != nil || state.Enabled || !state.CanManage || !state.Configured || len(state.Destinations) != 1 {
		t.Fatalf("initial state: %+v %v", state, err)
	}
	if state.Destinations[0].URL != "https://application.example.test/mail" {
		t.Fatal("private destination query escaped into status")
	}
	for _, enabled := range []bool{true, false, true} {
		state, err = service.SetBounceReporting(t.Context(), rig.did, enabled)
		if err != nil || state.Enabled != enabled || !state.CanManage {
			t.Fatalf("set %t: %+v %v", enabled, state, err)
		}
		if featureflags.OnFor(t.Context(), featureflags.ApplicationBounces, rig.did) != enabled {
			t.Fatal("stored preference differs from producer policy")
		}
		if featureflags.OnFor(t.Context(), featureflags.ApplicationBounces, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa") {
			t.Fatal("another account was enabled")
		}

	}
	// Merely opting in must not create or replay reports for old messages.
	reports, err := rig.store.PendingApplicationBounces(t.Context(), 50)
	if err != nil || len(reports) != 0 {
		t.Fatal("opt-in replayed reports")
	}
}

func TestMemberBounceReporting_UnconfiguredRequiresOperatorApproval(t *testing.T) {
	for _, mode := range []string{"missing", "no rollout", "expired", "environment off"} {
		t.Run(mode, func(t *testing.T) {
			service, rig := reportingServiceFixture(t)
			zero := 0
			switch mode {
			case "missing":
				if err := os.Remove(service.overridesPath); err != nil {
					t.Fatal(err)
				}
			case "no rollout", "expired":
				control := featureflags.Override{DIDs: []string{"did:plc:another-owner"}}
				if mode == "expired" {
					control.Rollout = &zero
					control.ExpiresAt = time.Now().UTC().Add(-time.Hour)
				}
				if err := featureflags.WriteSingleOverride(service.overridesPath, featureflags.ApplicationBounces, control); err != nil {
					t.Fatal(err)
				}
			case "environment off":
				service.features[featureflags.ApplicationBounces] = false
				featureflags.Init(service.features)
			}
			applyOverridesNow(service.overridesPath)
			state, err := service.GetBounceReporting(t.Context(), rig.did)
			if err != nil || state.CanManage {
				t.Fatalf("unapproved control allows owner management: %+v %v", state, err)
			}
			if _, err := service.SetBounceReporting(t.Context(), rig.did, true); !errors.Is(err, admin.ErrBounceReportingRestricted) {
				t.Fatalf("owner opted in without operator approval: %v", err)
			}
		})
	}
}

func TestMemberBounceReporting_IneligibleOwnerCanOptOut(t *testing.T) {
	service, rig := reportingServiceFixture(t)
	if _, err := service.SetBounceReporting(t.Context(), rig.did, true); err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.UpdateMemberStatus(t.Context(), rig.store, rig.did, relaystore.StatusSuspended, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetBounceReporting(t.Context(), rig.did, false); err != nil {
		t.Fatalf("suspended owner cannot opt out: %v", err)
	}
	if featureflags.OnFor(t.Context(), featureflags.ApplicationBounces, rig.did) {
		t.Fatal("owner remains opted in")
	}
	if _, err := service.SetBounceReporting(t.Context(), rig.did, true); !errors.Is(err, admin.ErrBounceReportingRestricted) {
		t.Fatal("suspended owner can opt back in")
	}
}

func TestMemberBounceReporting_RolloutCapacityIsClear(t *testing.T) {
	service, rig := reportingServiceFixture(t)
	dids := make([]string, featureflags.MaxAllowlistPerFlag)
	for i := range dids {
		dids[i] = fmt.Sprintf("did:plc:capacity%04d", i)
	}
	zero := 0
	if err := featureflags.WriteSingleOverride(service.overridesPath, featureflags.ApplicationBounces, featureflags.Override{DIDs: dids, Rollout: &zero}); err != nil {
		t.Fatal(err)
	}
	applyOverridesNow(service.overridesPath)
	_, err := service.SetBounceReporting(t.Context(), rig.did, true)
	if err == nil || !strings.Contains(err.Error(), "rollout is full") {
		t.Fatalf("capacity failure is not actionable: %v", err)
	}
}

func TestMemberBounceReporting_RestrictionsAndOtherTargets(t *testing.T) {
	service, rig := reportingServiceFixture(t)
	const other = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	zero := 0
	original := `{"application_bounces":{"dids":["` + other + `"],"rollout":0},"inbound_apps":{"value":true,"dids":[],"expires_at":null},"another_owner":{"value":false}}`
	if err := os.WriteFile(service.overridesPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	applyOverridesNow(service.overridesPath)
	if _, err := service.SetBounceReporting(t.Context(), rig.did, true); err != nil {
		t.Fatal(err)
	}
	if !featureflags.OnFor(t.Context(), featureflags.ApplicationBounces, other) {
		t.Fatal("another target was removed")
	}
	data, err := os.ReadFile(service.overridesPath)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if json.Unmarshal(fields["another_owner"], &v) != nil || v["value"] != false {
		t.Fatal("other owner's settings were lost")
	}
	off := false
	if err := featureflags.WriteSingleOverride(service.overridesPath, featureflags.ApplicationBounces, featureflags.Override{Value: &off}); err != nil {
		t.Fatal(err)
	}
	applyOverridesNow(service.overridesPath)
	if _, err := service.SetBounceReporting(t.Context(), rig.did, true); !errors.Is(err, admin.ErrBounceReportingRestricted) {
		t.Fatalf("operator off bypassed: %v", err)
	}
	if err := featureflags.WriteSingleOverride(service.overridesPath, featureflags.ApplicationBounces, featureflags.Override{Rollout: &zero}); err != nil {
		t.Fatal(err)
	}
	applyOverridesNow(service.overridesPath)
	if err := relaystoretest.UpdateMemberStatus(t.Context(), rig.store, rig.did, relaystore.StatusSuspended, "private operator note"); err != nil {
		t.Fatal(err)
	}
	state, err := service.GetBounceReporting(t.Context(), rig.did)
	if err != nil || state.CanManage {
		t.Fatalf("suspended account may enable reporting: %+v %v", state, err)
	}
	if _, err := service.SetBounceReporting(t.Context(), rig.did, true); !errors.Is(err, admin.ErrBounceReportingRestricted) {
		t.Fatal("suspended account allowed")
	}
}

func TestMemberBounceReporting_AliasShadowAndMissingRoute(t *testing.T) {
	service, rig := reportingServiceFixture(t)
	if _, err := relaystoretest.CreateAlias(t.Context(), rig.store, rig.did, "*", rig.domain, "recipient@example.test"); err != nil {
		t.Fatal(err)
	}
	state, err := service.GetBounceReporting(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	if state.Configured || len(state.Destinations) != 0 {
		t.Fatal("an alias-shadowed route was advertised as a reporting destination")
	}
	if _, err := service.SetBounceReporting(t.Context(), rig.did, true); !errors.Is(err, admin.ErrBounceReportingUnconfigured) {
		t.Fatalf("enabled without a usable application route: %v", err)
	}
}

func TestMemberBounceReporting_PreservesExpiry(t *testing.T) {
	service, rig := reportingServiceFixture(t)
	zero := 0
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	if err := featureflags.WriteSingleOverride(service.overridesPath, featureflags.ApplicationBounces, featureflags.Override{Rollout: &zero, ExpiresAt: expiry}); err != nil {
		t.Fatal(err)
	}
	applyOverridesNow(service.overridesPath)
	state, err := service.SetBounceReporting(t.Context(), rig.did, true)
	if err != nil || state.ExpiresAt != expiry.Format(time.RFC3339) {
		t.Fatalf("operator expiry changed: %+v %v", state, err)
	}
}

func TestMemberBounceReporting_BoundsRepeatedWrites(t *testing.T) {
	service, rig := reportingServiceFixture(t)
	service.limiter.clock = func() time.Time { return time.Date(2026, 10, 13, 7, 0, 0, 0, time.UTC) }
	if _, err := service.SetBounceReporting(t.Context(), rig.did, true); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetBounceReporting(t.Context(), rig.did, false); !errors.Is(err, admin.ErrBounceReportingRateLimited) {
		t.Fatalf("unbounded repeated persistent writes: %v", err)
	}
	state, err := service.GetBounceReporting(t.Context(), rig.did)
	if err != nil || !state.Enabled {
		t.Fatal("rate-limited request changed saved state")
	}
}

func TestOperatorBounceReportingAuthority_SessionAndRole(t *testing.T) {
	service, rig := reportingServiceFixture(t)
	token := "synthetic-operator-control-token-0123456789"
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	socketDir, err := os.MkdirTemp("/tmp", "reporting-authority-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "control.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := sessions.NewIssuer([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewVerifier([]byte("synthetic-session-secret-0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &RelayConfig{OperatorControlTokenFile: tokenFile, StateDir: filepath.Dir(service.overridesPath), Features: service.features}
	servers, err := startApplicationAuthorities(adminDeps{cfg: cfg, store: rig.store, sessionVerifier: verifier}, admincontrol.NewRuntime(admincontrol.RuntimeOptions{}), map[string]net.Listener{fdNameOperatorControl: listener})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, server := range servers {
			_ = server.Close()
		}
	})
	wire, err := appcontrol.NewClient(socket, "operator", token, time.Second, appcontrol.StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wire.Close)
	var result relaystore.BounceReportingStatus
	input := struct {
		DID string `json:"did"`
	}{rig.did}
	if err := wire.Call(t.Context(), "GetBounceReporting", input, &result); !errors.Is(err, appcontrol.ErrUnauthorized) {
		t.Fatalf("service credential alone allowed reporting read: %v", err)
	}
	const operatorDID = "did:plc:synthetic-viewer"
	if err := relaystoretest.GrantOperatorRole(t.Context(), rig.store, operatorDID, "viewer", "test"); err != nil {
		t.Fatal(err)
	}
	ticket, err := issuer.Issue(operatorDID, "", "", "synthetic-browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	ctx := appcontrol.WithOperatorSession(t.Context(), ticket, "synthetic-browser")
	if err := wire.Call(ctx, "GetBounceReporting", input, &result); err != nil {
		t.Fatalf("viewer cannot read member reporting: %v", err)
	}
	if result.Enabled || !result.Configured || len(result.Destinations) != 1 || result.Destinations[0].URL != "https://application.example.test" {
		t.Fatalf("incorrect or private reporting state: %+v", result)
	}
	if err := relaystoretest.RevokeOperatorRole(t.Context(), rig.store, operatorDID, "test"); err != nil {
		t.Fatal(err)
	}
	if err := wire.Call(ctx, "GetBounceReporting", input, &result); !errors.Is(err, appcontrol.ErrForbidden) {
		t.Fatalf("revoked viewer retained access: %v", err)
	}
}

func TestMemberBounceReporting_PersistentPreferencesKeepLegacyRolloutUnchanged(t *testing.T) {
	service, rig := reportingServiceFixture(t)
	service.features[featureflags.ApplicationBouncePreferences] = true
	featureflags.Init(service.features)
	applyOverridesNow(service.overridesPath)
	ctx := t.Context()

	state, err := service.SetBounceReporting(ctx, rig.did, true)
	if err != nil || !state.OptedIn || !state.Enabled {
		t.Fatalf("enable = %+v, %v", state, err)
	}
	override, err := service.ownerControl()
	if err != nil || override == nil || len(override.DIDs) != 0 {
		t.Fatalf("account preference changed the legacy allowlist: %+v, %v", override, err)
	}

	rig.withPipeline(t)
	response := sendWithKey(rig, rig.apiKey, validBody(rig))
	var sent sendResponse
	if err := json.Unmarshal(response.Body.Bytes(), &sent); err != nil || response.Code != 200 || len(sent.Accepted) != 1 {
		t.Fatalf("send with account reporting: %d %s", response.Code, response.Body.String())
	}
	id := sent.Accepted[0].MessageID
	if err := rig.store.UpdateMessageStatusWithBounce(ctx, id, relaystore.MsgBounced, 550, "5.1.1", "recipient unavailable"); err != nil {
		t.Fatal(err)
	}
	reports, err := rig.store.PendingApplicationBounces(ctx, 50)
	if err != nil || len(reports) != 1 || reports[0].MessageRowID != id || reports[0].PreferenceRevision == 0 {
		t.Fatalf("new send did not capture the account preference: %+v, %v", reports, err)
	}

	service = newMemberBounceReporting(rig.store, filepath.Dir(service.overridesPath), service.features)
	state, err = service.GetBounceReporting(ctx, rig.did)
	if err != nil || !state.OptedIn || !state.Enabled {
		t.Fatalf("read saved preference from a new service = %+v, %v", state, err)
	}
	service.features[featureflags.ApplicationBounces] = false
	featureflags.Init(service.features)
	applyOverridesNow(service.overridesPath)
	state, err = service.GetBounceReporting(ctx, rig.did)
	if err != nil || state.Enabled || state.CanManage || !state.CanDisable {
		t.Fatalf("operator override = %+v, %v", state, err)
	}
	state, err = service.SetBounceReporting(ctx, rig.did, false)
	if err != nil || state.OptedIn || state.Enabled {
		t.Fatalf("opt out after operator override = %+v, %v", state, err)
	}
}

func TestMemberBounceReporting_OptOutWaitsForApplicationBouncePost(t *testing.T) {
	for _, mode := range []string{"saved preference", "legacy rollout"} {
		t.Run(mode, func(t *testing.T) {
			service, rig := reportingServiceFixture(t)
			if mode == "saved preference" {
				service.features[featureflags.ApplicationBouncePreferences] = true
				featureflags.Init(service.features)
				applyOverridesNow(service.overridesPath)
			}
			ctx := t.Context()
			if _, err := service.SetBounceReporting(ctx, rig.did, true); err != nil {
				t.Fatal(err)
			}
			route, found, err := rig.store.ResolveInboundRoute(ctx, "replies", rig.domain)
			if err != nil || !found {
				t.Fatalf("resolve report route: found=%t, err=%v", found, err)
			}
			id, err := rig.store.InsertMessageWithBounceRoute(ctx, &relaystore.Message{
				MemberDID: rig.did, FromAddr: "replies@" + rig.domain, ToAddr: "failed@example.test",
				MessageID: "<pending@" + rig.domain + ">", Status: relaystore.MsgQueued, CreatedAt: time.Now().UTC(),
			}, route.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := rig.store.UpdateMessageStatusWithBounce(ctx, id, relaystore.MsgBounced, 550, "5.1.1", "recipient unavailable"); err != nil {
				t.Fatal(err)
			}

			optOut := make(chan error, 1)
			client := &http.Client{Transport: stubRoundTripper{fn: func(req *http.Request) *http.Response {
				defer req.Body.Close()
				// The transport has the request but has not sent it yet.
				ctx, cancel := context.WithTimeout(req.Context(), 250*time.Millisecond)
				defer cancel()
				_, err := service.SetBounceReporting(ctx, rig.did, false)
				optOut <- err
				return &http.Response{StatusCode: http.StatusOK, Request: req}
			}}}
			worker := relay.NewInboundWebhookWorker(relay.InboundWebhookWorkerConfig{Store: rig.store, HTTPClient: client})
			workerCtx, stop := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() {
				defer close(done)
				worker.Run(workerCtx)
			}()
			defer func() { stop(); <-done }()
			select {
			case err := <-optOut:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("opt out before the POST finished: %v, want deadline exceeded", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("worker did not start the POST")
			}
			state, err := service.SetBounceReporting(ctx, rig.did, false)
			if err != nil || state.OptedIn || state.Enabled {
				t.Fatalf("opt out after the POST: %+v, %v", state, err)
			}
		})
	}
}
