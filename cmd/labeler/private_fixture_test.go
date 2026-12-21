// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/jetstream"
	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/scheduler"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/config"
	"github.com/gorilla/websocket"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	testPLCHost    = "plc.example.com"
	testPDSHost    = "pds.example.com"
	testHandle     = "alice.example.com"
	testFixtureDID = "did:plc:aaaaaaaaaaaaaaaaarhe6zhf"
)

func fixtureConfig(t *testing.T, handler http.HandlerFunc) *config.Config {
	t.Helper()
	dir, err := os.MkdirTemp("", "labeler-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener.Close()
	srv.Listener = listener
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return &config.Config{PrivateFixture: &config.PrivateFixtureConfig{
		PLCOrigin:    "https://" + testPLCHost,
		PDSOrigin:    "https://" + testPDSHost,
		SocketPath:   socket,
		CAFile:       ca,
		HandleDomain: "example.com",
		DNSAddress:   "127.0.0.1:1053",
	}}
}

func TestPrivateFixtureIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, pds, handle, reverse string
		wantErr                    bool
	}{
		{"matching private records", "https://" + testPDSHost, testHandle, testFixtureDID, false},
		{"different handle owner", "https://" + testPDSHost, testHandle, "did:plc:aaaaaaaaaaaaaaaaczyfxtrk", true},
		{"off-provider DID", "https://outside.example.com", testHandle, testFixtureDID, true},
		{"off-provider PDS path", "https://" + testPDSHost + "/wrong", testHandle, testFixtureDID, true},
		{"outside fixture handle", "https://" + testPDSHost, "alice.example.net", testFixtureDID, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fixtureConfig(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Host + r.URL.Path {
				case testPLCHost + "/" + testFixtureDID:
					json.NewEncoder(w).Encode(map[string]any{
						"id":          testFixtureDID,
						"alsoKnownAs": []string{"at://" + tc.handle},
						"service":     []map[string]string{{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": tc.pds}},
					})
				case testPDSHost + "/xrpc/com.atproto.identity.resolveHandle":
					if r.URL.Query().Get("handle") != testHandle {
						t.Error("unexpected private handle query")
						http.Error(w, "bad handle", 400)
						return
					}
					json.NewEncoder(w).Encode(map[string]string{"did": tc.reverse})
				default:
					t.Errorf("unexpected request %s %s", r.Host, r.URL.Path)
					http.NotFound(w, r)
				}
			})
			network, err := newLabelerNetwork(cfg)
			if err != nil {
				t.Fatal(err)
			}
			handle, err := network.handles.ResolveHandle(t.Context(), testFixtureDID)
			if err == nil {
				err = network.handles.VerifyHandle(t.Context(), handle, testFixtureDID)
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("handle %q, error = %v, want error %t", handle, err, tc.wantErr)
			}
			if _, err := network.fixture.resolvePDS(t.Context(), testFixtureDID); (err != nil) != (tc.pds != cfg.PrivateFixture.PDSOrigin) {
				t.Errorf("resolvePDS for %s: %v", tc.pds, err)
			}
		})
	}
}

func TestPrivateFixtureTransportDeniesOtherOriginsAndRedirects(t *testing.T) {
	cfg := fixtureConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == testPDSHost && r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://"+testPDSHost+"/redirected", http.StatusFound)
			return
		}
		t.Errorf("unexpected request %s %s", r.Host, r.URL.Path)
		http.NotFound(w, r)
	})
	network, err := newLabelerNetwork(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{
		"https://outside.example.com/secret",
		"http://" + testPDSHost + "/secret",
		"https://user@" + testPDSHost + "/secret",
		"https://" + testPDSHost + "/redirect",
	} {
		if resp, err := network.pdsClient.Get(url); err == nil {
			resp.Body.Close()
			t.Errorf("accepted %s", url)
		}
	}
	req := httptest.NewRequest(http.MethodGet, cfg.PrivateFixture.PDSOrigin+"/secret", nil)
	req.RequestURI = ""
	req.Host = "outside.example.com"
	if resp, err := network.pdsClient.Do(req); err == nil {
		resp.Body.Close()
		t.Error("accepted alternate Host header")
	}
	cfg.PrivateFixture.PDSOrigin = "https://wrong.name.example.com"
	network, err = newLabelerNetwork(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := network.pdsClient.Get(cfg.PrivateFixture.PDSOrigin + "/secret"); err == nil {
		resp.Body.Close()
		t.Error("accepted certificate for wrong hostname")
	}

	if err := os.WriteFile(cfg.PrivateFixture.CAFile, []byte("invalid PEM"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newLabelerNetwork(cfg); err == nil {
		t.Error("accepted invalid CA bundle")
	}
}

func TestPrivateFixtureJetstreamUsesUnixTLS(t *testing.T) {
	const feedHost = "jetstream.example.com"
	cfg := fixtureConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != feedHost || r.URL.Path != "/subscribe" ||
			r.URL.Query().Get("wantedCollections") != "email.atmos.attestation" ||
			r.URL.Query().Get("cursor") != "100" {
			t.Errorf("unexpected feed request %s %s", r.Host, r.URL)
			http.NotFound(w, r)
			return
		}
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if err := conn.WriteJSON(jetstream.Event{DID: testFixtureDID, TimeUS: 101, Kind: "commit", Commit: &jetstream.Commit{
			Operation: "delete", Collection: "email.atmos.attestation", RKey: "fixture",
		}}); err != nil {
			t.Error(err)
		}
	})
	network, err := newLabelerNetwork(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var events []jetstream.ReceivedAttestation
	consumer := jetstream.NewConsumer("wss://"+feedHost+"/subscribe", network.jetstream, func(att jetstream.ReceivedAttestation) error {
		events = append(events, att)
		cancel()
		return nil
	})
	consumer.SetCursor(100)
	consumer.Run(ctx)
	want := []jetstream.ReceivedAttestation{{DID: testFixtureDID, RKey: "fixture", Operation: "delete", TimeUS: 101}}
	if !reflect.DeepEqual(events, want) || consumer.Cursor() != 101 {
		t.Fatalf("events = %v, cursor = %d", events, consumer.Cursor())
	}
}

func TestPrivateFixtureFeedSkipsTombstonedDID(t *testing.T) {
	const feedHost = "jetstream.example.com"
	const tombstoned = "did:plc:aaaaaaaaaaaaaaaaczyfxtrk"
	cfg := fixtureConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host + r.URL.Path {
		case testPLCHost + "/" + tombstoned:
			w.WriteHeader(http.StatusGone)
		case testPLCHost + "/" + testFixtureDID:
			json.NewEncoder(w).Encode(map[string]any{
				"id":      testFixtureDID,
				"service": []map[string]string{{"id": "#atproto_pds", "serviceEndpoint": "https://" + testPDSHost}},
			})
		case feedHost + "/subscribe":
			upgrader := websocket.Upgrader{}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			for i, did := range []string{tombstoned, testFixtureDID} {
				if err := conn.WriteJSON(jetstream.Event{DID: did, TimeUS: int64(101 + i), Kind: "commit", Commit: &jetstream.Commit{
					Operation: "create", Collection: "email.atmos.attestation", RKey: "fixture",
				}}); err != nil {
					t.Error(err)
					return
				}
			}
		default:
			t.Errorf("unexpected request %s %s", r.Host, r.URL)
			http.NotFound(w, r)
		}
	})
	network, err := newLabelerNetwork(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var handled []string
	handler := network.fixture.filterAttestations(ctx, func(att jetstream.ReceivedAttestation) error {
		handled = append(handled, att.DID)
		if att.DID == testFixtureDID {
			cancel()
		}
		return nil
	})
	consumer := jetstream.NewConsumer("wss://"+feedHost+"/subscribe", network.jetstream, handler)
	consumer.SetCursor(100)
	consumer.Run(ctx)
	if len(handled) != 1 || handled[0] != testFixtureDID || consumer.Cursor() != 102 {
		t.Fatalf("handled = %v, cursor = %d, want the second DID at 102", handled, consumer.Cursor())
	}
}

func TestPrivateFixtureFeedRetriesUncertainPLCResults(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{http.StatusServiceUnavailable, ""},
		{http.StatusOK, "{"},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			cfg := fixtureConfig(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			})
			network, err := newLabelerNetwork(cfg)
			if err != nil {
				t.Fatal(err)
			}
			handle := network.fixture.filterAttestations(t.Context(), func(jetstream.ReceivedAttestation) error {
				t.Fatal("an unresolved DID reached attestation storage")
				return nil
			})
			if err := handle(jetstream.ReceivedAttestation{DID: testFixtureDID, Operation: "create"}); err == nil {
				t.Error("expected a retryable PLC error")
			}
		})
	}
}

type fixtureDNSQueries struct {
	txt []string
	mx  []string
}

func (r *fixtureDNSQueries) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.txt = append(r.txt, name)
	return nil, nil
}

func (r *fixtureDNSQueries) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	r.mx = append(r.mx, name)
	return nil, nil
}

func TestPrivateFixtureDNSQueriesAreAbsolute(t *testing.T) {
	queries := &fixtureDNSQueries{}
	resolver := fixtureDNSResolver{queries}
	for _, name := range []string{"missing.test", "missing.test."} {
		resolver.LookupTXT(t.Context(), name)
		resolver.LookupMX(t.Context(), name)
	}
	want := []string{"missing.test.", "missing.test."}
	if !reflect.DeepEqual(queries.txt, want) || !reflect.DeepEqual(queries.mx, want) {
		t.Fatalf("TXT %v, MX %v, want absolute DNS queries %v", queries.txt, queries.mx, want)
	}
}

func TestPrivateFixtureDNSUsesConfiguredLoopback(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cfg := fixtureConfig(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected HTTP request %s", r.URL)
		http.NotFound(w, r)
	})
	cfg.PrivateFixture.DNSAddress = conn.LocalAddr().String()
	network, err := newLabelerNetwork(cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var buf [512]byte
		n, from, err := conn.ReadFrom(buf[:])
		if err != nil {
			done <- err
			return
		}
		var req dnsmessage.Message
		if err := req.Unpack(buf[:n]); err != nil {
			done <- err
			return
		}
		question := req.Questions[0]
		if question.Type != dnsmessage.TypeTXT || question.Name.String() != "_atmos-control.fixture.test." {
			t.Errorf("unexpected DNS question %v", question)
		}
		req.Header.Response = true
		req.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.TXTResource{TXT: []string{"did=" + testFixtureDID}},
		}}
		data, err := req.Pack()
		if err == nil {
			_, err = conn.WriteTo(data, from)
		}
		done <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	txt, err := network.dns.LookupTXT(ctx, "_atmos-control.fixture.test")
	if err != nil || len(txt) != 1 || txt[0] != "did="+testFixtureDID {
		t.Fatalf("fixture DNS response = %v, %v", txt, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cfg.PrivateFixture.DNSAddress = "192.0.2.1:53"
	if _, err := newLabelerNetwork(cfg); err == nil {
		t.Error("accepted a DNS resolver outside loopback")
	}
}

func TestPrivateFixtureBootstrapAndRechecks(t *testing.T) {
	const missing = "did:plc:aaaaaaaaaaaaaaaaczyfxtrk"
	var recordGone, tombstoned atomic.Bool
	cfg := fixtureConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host + r.URL.Path {
		case testPLCHost + "/" + testFixtureDID:
			if tombstoned.Load() {
				w.WriteHeader(http.StatusGone)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"id":      testFixtureDID,
				"service": []map[string]string{{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://" + testPDSHost}},
			})
		case testPLCHost + "/" + missing:
			json.NewEncoder(w).Encode(map[string]any{
				"id":      missing,
				"service": []map[string]string{{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://outside.example.com"}},
			})
		case testPDSHost + "/xrpc/com.atproto.repo.listRecords":
			if r.URL.Query().Get("repo") != testFixtureDID {
				t.Error("queried a repository outside the fixture")
			}
			w.Write([]byte(`{"records":[{"uri":"at://` + testFixtureDID + `/email.atmos.attestation/fixture","value":{"domain":"fixture.test","dkimSelectors":["fixture"]}}]}`))
		case testPDSHost + "/xrpc/com.atproto.repo.getRecord":
			if r.URL.Query().Get("rkey") != "fixture" {
				t.Error("queried the wrong attestation")
			}
			if recordGone.Load() {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"error":"RecordNotFound"}`))
			}
		default:
			t.Errorf("unexpected request %s %s", r.Host, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	network, err := newLabelerNetwork(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	st, err := store.New(filepath.Join(t.TempDir(), "labels.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key := filepath.Join(t.TempDir(), "signing.key")
	if err := label.GenerateKey(key); err != nil {
		t.Fatal(err)
	}
	signer, err := label.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	mgr := label.NewManager(signer, st, &passDNS{}, &passDomain{method: "atmos-control"})

	bootstrap := func(did string, want int) {
		t.Helper()
		b := &bootstrapper{
			client: network.plcClient, plcURL: network.plcURL, pdsClient: network.pdsClient,
			fixture: network.fixture, store: st, adminToken: "synthetic",
			onAtt: func(att jetstream.ReceivedAttestation) error { return handleAttestation(ctx, st, mgr, att) },
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/admin/bootstrap?did="+did, nil)
		req.Header.Set("Authorization", "Bearer synthetic")
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("bootstrap returned %d, want %d: %s", rec.Code, want, rec.Body)
		}
	}
	assertLabel := func(want bool) {
		t.Helper()
		active, err := st.GetActiveLabelsForDID(ctx, testFixtureDID)
		if err != nil {
			t.Fatal(err)
		}
		if !want && len(active) != 0 {
			t.Fatalf("%d labels still active", len(active))
		}
		if want && (len(active) != 1 || active[0].Src != signer.DID() || len(active[0].Sig) == 0) {
			t.Fatalf("wanted a signed test label, got %v", active)
		}
	}
	bootstrap(missing, http.StatusBadGateway)
	bootstrap(testFixtureDID, http.StatusOK)
	assertLabel(true)

	records := scheduler.NewPDSRecordChecker(mgr, st, network.plcURL, network.pdsClient, network.fixture.resolvePDS, time.Hour, time.Millisecond)
	if err := records.RunOnce(ctx); err != nil || records.Stats().ChecksPresent != 1 {
		t.Fatalf("private PDS check did not find the attestation: %v", err)
	}
	recordGone.Store(true)
	if err := records.RunOnce(ctx); err != nil || records.Stats().ChecksGone != 1 {
		t.Fatalf("private PDS check did not detect deletion: %v", err)
	}
	assertLabel(false)

	bootstrap(testFixtureDID, http.StatusOK)
	assertLabel(true)
	tombstoned.Store(true)
	tombstones := scheduler.NewTombstoneChecker(mgr, st, network.plcURL, network.plcClient, time.Hour, time.Millisecond)
	if err := tombstones.RunOnce(ctx); err != nil || tombstones.Stats().ChecksTombstoned != 1 {
		t.Fatalf("private PLC check did not detect the tombstone: %v", err)
	}
	assertLabel(false)
}

func TestLabelerInitPreservesInvalidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := []byte(`{"privateFixture":{}}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := initState(path); err == nil {
		t.Error("init accepted a private configuration without a feed selection")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(data) {
		t.Error("init replaced the invalid private configuration")
	}
}
