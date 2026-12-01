// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersInboundPolicyProjectsDNSState(t *testing.T) {
	api, store := testAccountAPI(t)
	seedAliasMember(t, store, "did:plc:inbound-owner", "owner.test")
	api.SetConsoleDomainDependencies(ConsoleDomainDependencies{DNSVerifier: consoleDNSFixture{}})
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	proof, err := issuer.Issue("did:plc:inbound-owner", "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, domain, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "/builders/v1/admin/account/domain/"+domain+"/inbound-policy", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer scoped")
		request.Header.Set("X-Comail-Account-Session", proof)
		request.Header.Set("User-Agent", "browser")
		result := httptest.NewRecorder()
		api.ServeHTTP(result, request)
		return result
	}
	initial := call("GET", "owner.test", "")
	if initial.Code != 200 {
		t.Fatalf("read=%d %s", initial.Code, initial.Body.String())
	}
	if change := call("PUT", "owner.test", "{}"); change.Code != http.StatusForbidden {
		t.Fatalf("write returned %d", change.Code)
	}
	var result struct{ DesiredMode, EffectiveMode, TransitionStatus, DNSClassification string }
	if err := json.Unmarshal(initial.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.DesiredMode != "external" || result.EffectiveMode != "external" || result.TransitionStatus != "active" || result.DNSClassification != "external" {
		t.Fatalf("caller replaced transition policy: %+v", result)
	}
	if foreign := call("GET", "missing.test", ""); foreign.Code != 404 {
		t.Fatalf("missing=%d", foreign.Code)
	}
}

func TestInboundModeCannotBeChangedThroughRelay(t *testing.T) {
	api, _, _, token := newBuildersInboundAPI(t)
	path := "/builders/v1/admin/account/domains/" + inboundDomain + "/inbound-mode?did=" + inboundOwnerDID
	body := `{"desiredMode":"forward_all","effectiveMode":"forward_all","transitionStatus":"active","dnsMatchAt":"2026-10-17T14:00:00Z","forwardTo":"dest@example.test","expectedVersion":1,"reason":"owner choice"}`
	read := buildersInboundRequest(http.MethodGet, path, token, "inbound-browser", "")
	w := httptest.NewRecorder()
	api.ServeHTTP(w, read)
	if w.Code != http.StatusOK {
		t.Fatalf("scoped GET status = %d, want 200: %s", w.Code, w.Body.String())
	}

	write := buildersInboundRequest(http.MethodPut, path, token, "inbound-browser", body)
	w = httptest.NewRecorder()
	api.ServeHTTP(w, write)
	if w.Code != http.StatusForbidden {
		t.Fatalf("scoped PUT status = %d, want 403: %s", w.Code, w.Body.String())
	}

	adminWrite := httptest.NewRequest(http.MethodPut, strings.Replace(path, "/builders/v1", "", 1), strings.NewReader(body))
	adminWrite.Header.Set("Authorization", "Bearer test-admin-token")
	w = httptest.NewRecorder()
	api.ServeHTTP(w, adminWrite)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("raw admin PUT status = %d, want 405: %s", w.Code, w.Body.String())
	}
}
