// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/admin"
)

func TestAppProxyPreservesSessionAndDoesNotFallbackOnFailure(t *testing.T) {
	owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "app.example.test" || r.Header.Get("Cookie") != "session=synthetic" || r.UserAgent() != "browser" {
			t.Error("original auth context was lost")
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer owner.Close()
	proxy, err := newApplicationProxy(owner.URL)
	if err != nil {
		t.Fatal(err)
	}
	legacyCalled := false
	legacy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { legacyCalled = true; w.WriteHeader(299) })
	handler := routePrivateApplications(&applicationServices{operator: proxy}, legacy)
	r := httptest.NewRequest(http.MethodPost, "https://app.example.test/admin/newsletter", nil)
	r.Header.Set("Cookie", "session=synthetic")
	r.Header.Set("Accept", "text/html")
	r.Header.Set("User-Agent", "browser")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || legacyCalled {
		t.Fatal("failed app request reached the embedded app")
	}
	for _, path := range []string{"/enroll/attest/callback", "/api/v1/send"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != 299 {
			t.Fatalf("non-owner route %s intercepted", path)
		}
	}
}

func TestApplicationProxyRejectsNonLoopbackOrigins(t *testing.T) {
	for _, origin := range []string{"https://example.test", "http://localhost:8094", "http://0.0.0.0:8094", "http://127.0.0.1:8094/path", "http://user@127.0.0.1:8094", "http://127.0.0.1:8094?x=1"} {
		if _, err := newApplicationProxy(origin); err == nil {
			t.Fatalf("accepted unsafe owner origin %q", origin)
		}
	}
}

func TestRelayRejectsRemovedProductConfiguration(t *testing.T) {
	for _, field := range []string{"inboxCapability", "inboxAppSocket", "stalwartAdminSecretFile", "inboxOfferingOwnerDID", "inboxFeatureEnabled"} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(`{"`+field+`":"synthetic"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("removed field %s accepted: %v", field, err)
		}
	}
}

func TestAppMetricsOnlyUsePrivateOperatorRoute(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("metrics leaked local credential")
		}
		if r.URL.Path != "/metrics" {
			t.Errorf("metrics path=%s", r.URL.Path)
		}
		w.WriteHeader(204)
	})
	fallback := http.NotFoundHandler()
	handler := routePrivateApplications(&applicationServices{operator: app}, fallback)
	for _, test := range []struct {
		path string
		code int
	}{{"/metrics/operator", 204}, {"/metrics/inbox", 404}} {
		rec := httptest.NewRecorder()
		request := httptest.NewRequest("GET", test.path, nil)
		request.Header.Set("Authorization", "Bearer private-metrics-token")
		handler.ServeHTTP(rec, request)
		if rec.Code != test.code {
			t.Fatalf("%s=%d", test.path, rec.Code)
		}
	}
}

func TestIndependentRelayRuntimeAcceptsAuthorizedDurableSubmission(t *testing.T) {
	rig := newRFC8058TestRig(t)
	apps, err := newApplicationServices(rig.h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer apps.Close()
	handler := http.HandlerFunc(rig.h.HandleSendAPI)
	body := `{"from":"alice@` + rig.domain + `","to":"recipient@ordinary.test","subject":"independent","text":"synthetic"}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, authedRequest(rig.sendAPITestRig, body))
	if response.Code != http.StatusOK {
		t.Fatalf("authorized send=%d %s", response.Code, response.Body.String())
	}
	entries := rig.spooledEntries(t)
	if len(entries) != 1 || entries[0].To.Email != "recipient@ordinary.test" {
		t.Fatalf("durable entries=%+v", entries)
	}
}

func TestOptionalOperatorOwnsBrowserRoutesBeforeMutations(t *testing.T) {
	paths := []string{"/operator/login", "/operator/oauth/callback?state=synthetic", "/ui/", "/admin/flags", "/admin/flags/ui/override", "/admin/sentinel/alerts?format=html", "/admin/sentinel/alerts/1/ack-ui", "/admin/waitlist", "/admin/newsletter"}
	for _, configured := range []bool{false, true} {
		var ownerCalls atomic.Int64
		localCalls := 0
		owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ownerCalls.Add(1)
			if r.Host != "admin.example.test" || r.Header.Get("Cookie") != "operator=synthetic" || r.Header.Get("Origin") != "https://admin.example.test" {
				t.Error("owner browser context lost")
			}
			w.WriteHeader(202)
		}))
		apps := &applicationServices{}
		if configured {
			var err error
			apps, err = newApplicationServices(&RelayConfig{OperatorAppURL: owner.URL})
			if err != nil {
				t.Fatal(err)
			}
		}
		local := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { localCalls++; w.WriteHeader(204) })
		handler := routePrivateApplications(apps, local)
		for _, path := range paths {
			r := httptest.NewRequest(http.MethodPost, "https://admin.example.test"+path, strings.NewReader("synthetic"))
			r.Header.Set("Cookie", "operator=synthetic")
			r.Header.Set("Accept", "text/html")
			r.Header.Set("Origin", "https://admin.example.test")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			want := 404
			if configured {
				want = 202
			}
			if w.Code != want {
				t.Errorf("configured=%v %s=%d want%d", configured, path, w.Code, want)
			}
		}
		for _, path := range []string{"/operator/login", "/operator/oauth/callback", "/admin/flags/ui/override", "/admin/sentinel/alerts/1/ack-ui"} {
			r := httptest.NewRequest(http.MethodPost, "https://admin.example.test"+path, nil)
			r.Header.Set("Authorization", "Bearer private-relay-credential")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusNotFound {
				t.Errorf("service credential reached browser route %s=%d", path, w.Code)
			}
		}
		if localCalls != 0 {
			t.Fatalf("browser requests reached local mutation handlers=%d", localCalls)
		}
		for _, path := range []string{"/admin/flags/overrides", "/admin/flags/report", "/admin/sentinel/alerts?format=json", "/admin/members", "/admin/enroll"} {
			r := httptest.NewRequest(http.MethodGet, "https://admin.example.test"+path, nil)
			r.Header.Set("Authorization", "Bearer synthetic-machine")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != 204 {
				t.Errorf("machine API %s=%d", path, w.Code)
			}
		}
		if configured && ownerCalls.Load() != int64(len(paths)) {
			t.Fatalf("owner calls=%d", ownerCalls.Load())
		}
		owner.Close()
	}
}

func TestOperatorProxyKeepsActualRelayBearerAPI(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	const token = "synthetic-relay-admin-token"
	local := admin.New(store, token, "example.test")
	var ownerCalls atomic.Int64
	owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ownerCalls.Add(1)
		t.Error("Relay bearer API forwarded to Operator")
	}))
	defer owner.Close()
	for _, origin := range []string{"", owner.URL} {
		apps, err := newApplicationServices(&RelayConfig{OperatorAppURL: origin})
		if err != nil {
			t.Fatal(err)
		}
		handler := routePrivateApplications(apps, local)
		request := httptest.NewRequest(http.MethodGet, "/admin/members", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("Relay bearer API=%d %s", response.Code, response.Body.String())
		}
		anonymous := httptest.NewRequest(http.MethodPost, "/admin/enroll-start", strings.NewReader(`{}`))
		anonymous.Header.Set("Content-Type", "application/json")
		want := httptest.NewRecorder()
		local.ServeHTTP(want, anonymous.Clone(anonymous.Context()))
		got := httptest.NewRecorder()
		handler.ServeHTTP(got, anonymous)
		if got.Code != want.Code || got.Body.String() != want.Body.String() {
			t.Fatalf("anonymous enrollment local gate changed got%d want%d", got.Code, want.Code)
		}
	}
	if ownerCalls.Load() != 0 {
		t.Fatal("local credentials crossed product boundary")
	}
}
