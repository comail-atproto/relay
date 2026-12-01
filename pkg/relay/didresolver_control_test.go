// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/domain"
)

type handleTestTransport struct {
	http.RoundTripper
	host string
}

type absentControlTXT struct{}

func (absentControlTXT) LookupTXT(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{IsNotFound: true}
}

func TestDomainControlSkipsUnrelatedHandleLookup(t *testing.T) {
	const did = "did:plc:member"
	var reverseLookups atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/"+did {
			_ = json.NewEncoder(w).Encode(DIDDocument{ID: did, AlsoKnownAs: []string{"at://alice.example.test"}})
			return
		}
		reverseLookups.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	client := srv.Client()
	client.Transport = handleTestTransport{client.Transport, srv.Listener.Addr().String()}
	r := NewDIDResolver(client, srv.URL)
	r.lookupTXT = func(context.Context, string) ([]string, error) {
		reverseLookups.Add(1)
		return nil, &net.DNSError{IsTimeout: true}
	}
	v := domain.NewVerifier(HandleResolverAdapter{R: r}, absentControlTXT{})
	ok, method, err := v.Verify(t.Context(), did, "example.test")
	if ok || method != "" || err != nil {
		t.Errorf("unrelated handle without DNS proof = (%v, %q, %v), want definitive denial", ok, method, err)
	}
	if got := reverseLookups.Load(); got != 0 {
		t.Errorf("reverse lookups = %d, want none for an unrelated handle", got)
	}
}

func (tr handleTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Host = tr.host
	return tr.RoundTripper.RoundTrip(req)
}

func TestHandleResolverAdapterVerifiesBinding(t *testing.T) {
	const did = "did:plc:member"
	absent := &net.DNSError{IsNotFound: true}
	for _, tc := range []struct {
		name        string
		docID       string
		handle      string
		httpsDID    string
		httpsStatus int
		records     []string
		dnsErr      error
		wantHandle  bool
		wantAbsent  bool
	}{
		{name: "DNS binding", records: []string{"did=" + did}, wantHandle: true},
		{name: "duplicate DNS binding", records: []string{"v=unrelated", "did=" + did, "did=" + did}, wantHandle: true},
		{name: "HTTPS binding", httpsDID: did, dnsErr: absent, wantHandle: true},
		{name: "stale claim", httpsDID: "did:plc:other", records: []string{"did=did:plc:other"}, wantAbsent: true},
		{name: "missing binding", dnsErr: absent, wantAbsent: true},
		{name: "conflicting DNS", records: []string{"did=" + did, "did=did:plc:other"}, wantAbsent: true},
		{name: "conflicting DNS reversed", records: []string{"did=did:plc:other", "did=" + did}, wantAbsent: true},
		{name: "DNS outage", dnsErr: &net.DNSError{IsTimeout: true}},
		{name: "HTTPS outage", httpsStatus: http.StatusServiceUnavailable, dnsErr: absent},
		{name: "canceled lookup", dnsErr: context.Canceled},
		{name: "wrong document", docID: "did:plc:other", records: []string{"did=" + did}, wantAbsent: true},
		{name: "invalid handle URI", handle: "example.test/path", records: []string{"did=" + did}, wantAbsent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handle, docID := tc.handle, tc.docID
			if handle == "" {
				handle = "example.test"
			}
			if docID == "" {
				docID = did
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/"+did {
					_ = json.NewEncoder(w).Encode(DIDDocument{ID: docID, AlsoKnownAs: []string{"at://" + handle}})
				} else if tc.httpsStatus != 0 {
					w.WriteHeader(tc.httpsStatus)
				} else if req.URL.Path == "/.well-known/atproto-did" && tc.httpsDID != "" {
					_, _ = w.Write([]byte(tc.httpsDID))
				} else {
					http.NotFound(w, req)
				}
			}))
			defer srv.Close()
			client := srv.Client()
			client.Transport = handleTestTransport{client.Transport, srv.Listener.Addr().String()}
			r := NewDIDResolver(client, srv.URL)
			r.lookupTXT = func(context.Context, string) ([]string, error) { return tc.records, tc.dnsErr }
			adapter := HandleResolverAdapter{R: r}
			got, err := adapter.ResolveHandle(t.Context(), did)
			if err == nil {
				err = adapter.VerifyHandle(t.Context(), got, did)
			}
			if err != nil {
				got = ""
			}
			if tc.wantHandle {
				if got != handle || err != nil {
					t.Fatalf("ResolveHandle = (%q, %v), want verified handle", got, err)
				}
			} else if got != "" || err == nil || errors.Is(err, domain.ErrProofAbsent) != tc.wantAbsent {
				t.Fatalf("ResolveHandle = (%q, %v), want error with proof absent=%v", got, err, tc.wantAbsent)
			}
		})
	}
}
