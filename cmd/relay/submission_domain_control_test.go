// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/domain"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestBounceHoldBlocksSendAndQueueRelease(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	ctx := t.Context()
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
	if rec.Code != http.StatusOK || rig.h.queue.Depth() != 1 {
		t.Fatalf("initial send: status=%d depth=%d", rec.Code, rig.h.queue.Depth())
	}
	check := authoritativeMemberSafetyPolicyCheck(rig.store, nil)
	if _, err := rig.store.InsertMessage(ctx, &relaystore.Message{MemberDID: rig.did, Status: relaystore.MsgBounced, SMTPCode: 550, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	config := relay.DefaultBounceConfig()
	config.MinSendsForBounce = 1
	bp := relay.NewBounceProcessor(rig.store, config)
	if action, err := bp.RecordBounce(ctx, rig.did, "bob@example.test", "550 bounced"); err != nil || action != "suspended" {
		t.Fatalf("bounce action = %q, %v", action, err)
	}
	var status, reason string
	if err := relaystoretest.Accounts(rig.store).QueryRowContext(ctx, "SELECT status, suspend_reason FROM members WHERE did = ?", rig.did).Scan(&status, &reason); err != nil || status != relaystore.StatusActive || reason != "" {
		t.Errorf("account state = %q, %q, %v", status, reason, err)
	}
	rec = httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
	if rec.Code != http.StatusForbidden || rig.h.queue.Depth() != 1 {
		t.Fatalf("held send: status=%d depth=%d", rec.Code, rig.h.queue.Depth())
	}
	assertJSONErrorCode(t, rec.Body.Bytes(), "SUSPENDED")
	var denied *memberSafetyPolicyError
	if err := check(ctx, rig.did, rig.domain); !errors.As(err, &denied) || denied.temporary {
		t.Fatalf("queued mail release = %v, want permanent denial", err)
	}
	if err := relaystoretest.UpdateMemberStatus(ctx, rig.store, rig.did, relaystore.StatusActive, ""); err != nil {
		t.Fatal(err)
	}
	if err := check(ctx, rig.did, rig.domain); err != nil {
		t.Fatalf("release after operator reactivation: %v", err)
	}
}

func assertJSONErrorCode(t *testing.T, body []byte, want string) {
	t.Helper()
	var response sendErrorResponse
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("response is not JSON: %v; body=%q", err, body)
	}
	if response.Code != want {
		t.Fatalf("error code = %q, want %q; body=%q", response.Code, want, body)
	}
}

type stubSenderDomainControlVerifier struct {
	ok     bool
	method string
	err    error
	calls  int
	verify func(did, domain string) (bool, string, error)
	mu     sync.Mutex // PDS deliveries verify recipients concurrently
}

func (v *stubSenderDomainControlVerifier) Verify(_ context.Context, did, senderDomain string) (bool, string, error) {
	v.mu.Lock()
	v.calls++
	v.mu.Unlock()
	if v.verify != nil {
		return v.verify(did, senderDomain)
	}
	return v.ok, v.method, v.err
}

func TestSendAPIRejectsRegisteredDomainWithoutCurrentControl(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	verifier := &stubSenderDomainControlVerifier{}
	rig.h.domainControlVerifier = verifier

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	assertJSONErrorCode(t, rec.Body.Bytes(), "DOMAIN_CONTROL_INVALID")
	if rig.h.queue.Depth() != 0 {
		t.Fatalf("queue depth = %d, want 0", rig.h.queue.Depth())
	}
	if verifier.calls != 1 {
		t.Fatalf("control verifier calls = %d, want 1 at final acceptance", verifier.calls)
	}
}

func TestSendAPIDefersWhenCurrentControlCannotBeDetermined(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.h.domainControlVerifier = &stubSenderDomainControlVerifier{err: domain.ErrControlUnavailable}

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%q", rec.Code, rec.Body.String())
	}
	assertJSONErrorCode(t, rec.Body.Bytes(), "DOMAIN_CONTROL_UNAVAILABLE")
	if rig.h.queue.Depth() != 0 {
		t.Fatalf("queue depth = %d, want 0", rig.h.queue.Depth())
	}
}

func TestSenderDomainControlGateFailsClosedWhenUnwired(t *testing.T) {
	h := &submissionHandler{}
	err := h.senderDomainControlErr(context.Background(), "did:plc:member", "example.com")
	if err == nil {
		t.Fatal("senderDomainControlErr = nil, want fail-closed error")
	}
	var gateErr *submissionGateError
	if !errors.As(err, &gateErr) || gateErr.class != submissionGateDomainControlUnavailable {
		t.Fatalf("senderDomainControlErr = %T %v, want domain-control-unavailable gate", err, err)
	}
}

type controlTXTRecords map[string][]string

func (records controlTXTRecords) LookupTXT(_ context.Context, name string) ([]string, error) {
	if values, ok := records[name]; ok {
		return values, nil
	}
	return nil, &net.DNSError{Name: name, IsNotFound: true}
}

func TestSendAndQueueReleaseRecheckHandleBinding(t *testing.T) {
	for _, tc := range []struct {
		name       string
		outage     bool
		proof      string
		wantStatus int
		wantCode   string
	}{
		{name: "reassigned handle", wantStatus: http.StatusForbidden, wantCode: "DOMAIN_CONTROL_INVALID"},
		{name: "identity outage", outage: true, wantStatus: http.StatusServiceUnavailable, wantCode: "DOMAIN_CONTROL_UNAVAILABLE"},
		{name: "independent control proof during outage", outage: true, proof: "_atmos-control.", wantStatus: http.StatusOK},
		{name: "independent atproto proof during outage", outage: true, proof: "_atproto.", wantStatus: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			doc, err := json.Marshal(relay.DIDDocument{ID: rig.did, AlsoKnownAs: []string{"at://" + rig.domain}})
			if err != nil {
				t.Fatal(err)
			}
			var changed atomic.Bool
			client := &http.Client{Transport: stubRoundTripper{fn: func(req *http.Request) *http.Response {
				status, body := http.StatusOK, rig.did
				if changed.Load() && tc.outage {
					status, body = http.StatusServiceUnavailable, "unavailable"
				} else if req.URL.Path == "/"+rig.did {
					body = string(doc)
				} else if changed.Load() {
					body = "did:plc:newowner"
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
			}}}
			records := controlTXTRecords{}
			rig.h.domainControlVerifier = domain.NewVerifier(relay.HandleResolverAdapter{
				R: relay.NewDIDResolver(client, "https://identity.test"),
			}, records)
			checkRelease := authoritativeMemberSafetyPolicyCheck(rig.store, nil, memberSafetyPolicyDeps{
				domainControlCheck: rig.h.senderDomainControlErr,
			})
			if err := checkRelease(t.Context(), rig.did, rig.domain); err != nil {
				t.Fatalf("initial valid binding: %v", err)
			}
			changed.Store(true)
			if tc.proof != "" {
				records[tc.proof+rig.domain] = []string{"did=" + rig.did}
			}
			rec := httptest.NewRecorder()
			body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
			rig.h.HandleSendAPI(rec, authedRequest(rig, body))
			if rec.Code != tc.wantStatus {
				t.Fatalf("send status = %d, want %d; body=%s", rec.Code, tc.wantStatus, rec.Body)
			}
			err = checkRelease(t.Context(), rig.did, rig.domain)
			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("independent proof must allow queue release: %v", err)
				}
				return
			}
			assertJSONErrorCode(t, rec.Body.Bytes(), tc.wantCode)
			if rig.h.queue.Depth() != 0 {
				t.Fatal("rejected mail was queued")
			}
			var policyErr *memberSafetyPolicyError
			if !errors.As(err, &policyErr) || policyErr.temporary != tc.outage {
				t.Fatalf("queue release error = %v, want denied with temporary=%v", err, tc.outage)
			}
		})
	}
}
