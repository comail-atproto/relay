// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// scanFixturePLCJSON keeps only the PDS service entry from
// https://plc.directory/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa for deterministic tests.
const scanFixturePLCJSON = `{
  "service": [
    {"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "%s"}
  ]
}`

// scanFixtureDomainRecord models an active synthetic domain registration.
const scanFixtureDomainRecord = `{
  "$type": "at.marque.domain",
  "domain": "domain.example.com",
  "status": "active",
  "dnssec": true,
  "autoRenew": false,
  "createdAt": "2026-05-13T02:24:42Z",
  "registeredAt": "2026-05-11T05:15:18Z",
  "expiresAt": "2027-05-11T05:15:18Z",
  "nameServers": ["ns1.openprovider.nl", "ns2.openprovider.be"],
  "whoisPrivacy": "on",
  "atprotoHandle": "",
  "atprotoVerified": false
}`

// scanFixtureDNSRecord models the DNS entries in at.marque.dns/domain.example.com.
const scanFixtureDNSRecord = `{
  "$type": "at.marque.dns",
  "domain": "domain.example.com",
  "records": [
    {"name": "@", "recordType": "CNAME", "value": "app-proxy.example.com", "ttl": 600}
  ],
  "createdAt": "2026-05-13T02:59:19Z"
}`

// fakePDS serves getRecord and putRecord with CID-based swap checks.
type fakePDS struct {
	server  *httptest.Server
	records map[string]map[string]string // collection -> rkey -> raw JSON
	cids    map[string]string            // "<collection>/<rkey>" -> cid
	hits    map[string]int
}

func newFakePDS(t *testing.T) *fakePDS {
	t.Helper()
	f := &fakePDS{
		records: map[string]map[string]string{},
		cids:    map[string]string{},
		hits:    map[string]int{},
	}
	f.server = httptest.NewServer(f.buildMux())
	t.Cleanup(f.server.Close)
	return f
}

// newFakePDSTLS supplies an HTTPS origin that ResolvePDS accepts.
// Use server.Client() to trust its test certificate.
func newFakePDSTLS(t *testing.T) *fakePDS {
	t.Helper()
	f := &fakePDS{
		records: map[string]map[string]string{},
		cids:    map[string]string{},
		hits:    map[string]int{},
	}
	f.server = httptest.NewTLSServer(f.buildMux())
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakePDS) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/xrpc/com.atproto.repo.getRecord", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		collection := q.Get("collection")
		rkey := q.Get("rkey")
		f.hits[collection+"/"+rkey]++
		recs, ok := f.records[collection]
		if !ok {
			http.NotFound(w, r)
			return
		}
		body, ok := recs[rkey]
		if !ok {
			// Exercise the PDS record-not-found envelope, not just HTTP 404.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"InvalidRequest","message":"Could not locate record: at://` + q.Get("repo") + `/` + collection + `/` + rkey + `"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		envelope := map[string]any{
			"uri":   "at://" + q.Get("repo") + "/" + collection + "/" + rkey,
			"cid":   f.cids[collection+"/"+rkey],
			"value": json.RawMessage(body),
		}
		_ = json.NewEncoder(w).Encode(envelope)
	})
	mux.HandleFunc("/xrpc/com.atproto.repo.putRecord", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Repo       string          `json:"repo"`
			Collection string          `json:"collection"`
			Rkey       string          `json:"rkey"`
			Record     json.RawMessage `json:"record"`
			SwapRecord string          `json:"swapRecord,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, `{"error":"InvalidRequest","message":"bad body"}`, http.StatusBadRequest)
			return
		}
		key := body.Collection + "/" + body.Rkey
		if body.SwapRecord != "" && f.cids[key] != body.SwapRecord {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"InvalidSwap","message":"Record was modified"}`))
			return
		}
		if f.records[body.Collection] == nil {
			f.records[body.Collection] = map[string]string{}
		}
		f.records[body.Collection][body.Rkey] = string(body.Record)
		f.cids[key] = fmt.Sprintf("bafy-%s-%d", body.Rkey, len(body.Record))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"uri": "at://" + body.Repo + "/" + body.Collection + "/" + body.Rkey,
			"cid": f.cids[key],
		})
	})
	return mux
}

// setRecord seeds a fixture and its CID for swap-aware reads.
func (f *fakePDS) setRecord(collection, rkey, body, cid string) {
	if f.records[collection] == nil {
		f.records[collection] = map[string]string{}
	}
	f.records[collection][rkey] = body
	f.cids[collection+"/"+rkey] = cid
}

// fakePLC resolves test DIDs without external requests.
type fakePLC struct {
	server *httptest.Server
	// docs maps DID -> PDS endpoint URL.
	docs map[string]string
	// failingDIDs returns 500 to simulate PLC outages.
	failingDIDs map[string]bool
}

func newFakePLC(t *testing.T) *fakePLC {
	t.Helper()
	p := &fakePLC{docs: map[string]string{}, failingDIDs: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		did := strings.TrimPrefix(r.URL.Path, "/")
		did, _ = url.PathUnescape(did)
		if p.failingDIDs[did] {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		pdsURL, ok := p.docs[did]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(fmt.Sprintf(scanFixturePLCJSON, pdsURL)))
	})
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

func TestDetectMarqueDomain_RecordPresent(t *testing.T) {
	pds := newFakePDS(t)
	pds.setRecord("at.marque.domain", "domain.example.com", scanFixtureDomainRecord, detectionRecordCID)

	c := NewClient(http.DefaultClient, "", 2*time.Second)
	res, err := c.DetectMarqueDomain(context.Background(),
		"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", pds.server.URL, "domain.example.com")
	if err != nil {
		t.Fatalf("DetectMarqueDomain: %v", err)
	}
	if !res.Detected {
		t.Fatalf("Detected = false, want true")
	}
	if res.Record == nil {
		t.Fatalf("Record = nil, want non-nil")
	}
	if res.Record.Domain != "domain.example.com" {
		t.Errorf("Record.Domain = %q, want %q", res.Record.Domain, "domain.example.com")
	}
	if res.Record.Status != "active" {
		t.Errorf("Record.Status = %q, want active", res.Record.Status)
	}
	if !res.Record.DNSSEC {
		t.Errorf("Record.DNSSEC = false, want true")
	}
	if len(res.Record.NameServers) != 2 {
		t.Errorf("Record.NameServers len = %d, want 2", len(res.Record.NameServers))
	}
}

// TestDetectMarqueDomain_RecordDomainMismatch_NotDetected checks the
// record domain field: the rkey is chosen by whoever writes
// the repo, so a record stored under at.marque.domain/<B> whose domain
// field names A must not make B look Marque-managed.
func TestDetectMarqueDomain_RecordDomainMismatch_NotDetected(t *testing.T) {
	cases := map[string]string{
		"other domain":       strings.Replace(scanFixtureDomainRecord, `"domain": "domain.example.com"`, `"domain": "other.example"`, 1),
		"suffix of queried":  strings.Replace(scanFixtureDomainRecord, `"domain": "domain.example.com"`, `"domain": "example.com"`, 1),
		"missing domain":     strings.Replace(scanFixtureDomainRecord, `"domain": "domain.example.com",`, ``, 1),
		"empty domain field": strings.Replace(scanFixtureDomainRecord, `"domain": "domain.example.com"`, `"domain": ""`, 1),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if body == scanFixtureDomainRecord {
				t.Fatal("fixture rewrite did not apply")
			}
			pds := newFakePDS(t)
			pds.setRecord("at.marque.domain", "domain.example.com", body, detectionRecordCID)

			c := NewClient(http.DefaultClient, "", 2*time.Second)
			res, err := c.DetectMarqueDomain(context.Background(),
				"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", pds.server.URL, "domain.example.com")
			if err != nil {
				t.Fatalf("DetectMarqueDomain: %v", err)
			}
			if res.Detected {
				t.Fatalf("Detected = true for record domain mismatch, want false")
			}
			if res.Record != nil {
				t.Errorf("Record = %+v, want nil", res.Record)
			}
			if res.PDSHost != pds.server.URL {
				t.Errorf("PDSHost = %q, want %q", res.PDSHost, pds.server.URL)
			}
		})
	}
}

// DNS names are case-insensitive (RFC 4343), matching the EqualFold
// comparisons used elsewhere in this package.
func TestDetectMarqueDomain_RecordDomainCaseInsensitive(t *testing.T) {
	pds := newFakePDS(t)
	pds.setRecord("at.marque.domain", "Domain.Example.COM", scanFixtureDomainRecord, detectionRecordCID)

	c := NewClient(http.DefaultClient, "", 2*time.Second)
	res, err := c.DetectMarqueDomain(context.Background(),
		"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", pds.server.URL, "Domain.Example.COM")
	if err != nil {
		t.Fatalf("DetectMarqueDomain: %v", err)
	}
	if !res.Detected {
		t.Fatalf("Detected = false for case-only difference, want true")
	}
}

func TestDetectMarqueDomain_RecordAbsent_400Envelope(t *testing.T) {
	pds := newFakePDS(t)
	c := NewClient(http.DefaultClient, "", 2*time.Second)
	res, err := c.DetectMarqueDomain(context.Background(),
		"did:plc:somebogusdidvalue1234567890", pds.server.URL, "not-on-marque.test")
	if err != nil {
		t.Fatalf("DetectMarqueDomain returned error on absent record: %v", err)
	}
	if res.Detected {
		t.Fatalf("Detected = true, want false")
	}
	if res.Record != nil {
		t.Errorf("Record = %+v, want nil", res.Record)
	}
}

func TestDetectMarqueDomain_PDSUnreachable_NoError(t *testing.T) {
	closed := httptest.NewServer(http.NewServeMux())
	url := closed.URL
	closed.Close()

	c := NewClient(&http.Client{Timeout: 500 * time.Millisecond}, "", 500*time.Millisecond)
	res, err := c.DetectMarqueDomain(context.Background(),
		"did:plc:somebogusdidvalue1234567890", url, "domain.example.com")
	if err != nil {
		t.Fatalf("DetectMarqueDomain on unreachable PDS must NOT return error; got %v", err)
	}
	if res.Detected {
		t.Errorf("Detected = true, want false on unreachable PDS")
	}
}

func TestDetectMarqueDomain_ResolvesPDSViaPLC_WhenHostEmpty(t *testing.T) {
	// The client trusts the PDS test certificate and can also reach the
	// plain-HTTP PLC fixture.
	pds := newFakePDSTLS(t)
	pds.setRecord("at.marque.domain", "domain.example.com", scanFixtureDomainRecord, detectionRecordCID)
	plc := newFakePLC(t)
	plc.docs["did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"] = pds.server.URL

	c := NewClient(pds.server.Client(), plc.server.URL, 2*time.Second)
	res, err := c.DetectMarqueDomain(context.Background(),
		"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "", "domain.example.com")
	if err != nil {
		t.Fatalf("DetectMarqueDomain: %v", err)
	}
	if !res.Detected {
		t.Fatalf("Detected = false; expected resolution via PLC to find the record")
	}
	if res.PDSHost != pds.server.URL {
		t.Errorf("PDSHost = %q, want %q", res.PDSHost, pds.server.URL)
	}
}

func TestDetectMarqueDomain_PLCFailure_NoError(t *testing.T) {
	plc := newFakePLC(t)
	plc.failingDIDs["did:plc:somebogusdidvalue1234567890"] = true

	c := NewClient(http.DefaultClient, plc.server.URL, 500*time.Millisecond)
	res, err := c.DetectMarqueDomain(context.Background(),
		"did:plc:somebogusdidvalue1234567890", "", "domain.example.com")
	if err != nil {
		t.Fatalf("DetectMarqueDomain must not error on PLC failure; got %v", err)
	}
	if res.Detected {
		t.Errorf("Detected = true on PLC failure; should be false")
	}
}

func TestDetectMarqueDomain_TimeoutCap(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		http.NotFound(w, r)
	}))
	t.Cleanup(slow.Close)

	c := NewClient(&http.Client{Timeout: 5 * time.Second}, "", 100*time.Millisecond)
	start := time.Now()
	res, err := c.DetectMarqueDomain(context.Background(),
		"did:plc:somebogusdidvalue1234567890", slow.URL, "domain.example.com")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DetectMarqueDomain returned error on timeout: %v", err)
	}
	if res.Detected {
		t.Errorf("Detected = true after timeout; expected false")
	}
	if elapsed > 800*time.Millisecond {
		t.Errorf("Detection took %v; expected to abort near the 100ms timeout cap", elapsed)
	}
}

func TestDetectMarqueDomain_RejectsBlankArgs(t *testing.T) {
	c := NewClient(http.DefaultClient, "", DefaultTimeout)
	if _, err := c.DetectMarqueDomain(context.Background(), "", "https://pds.test", "domain.example.com"); err == nil {
		t.Errorf("DetectMarqueDomain with empty DID should return an error")
	}
	if _, err := c.DetectMarqueDomain(context.Background(), "did:plc:x", "https://pds.test", ""); err == nil {
		t.Errorf("DetectMarqueDomain with empty domain should return an error")
	}
}

// Inspect did:web request construction without a real HTTPS connection.
func TestResolvePDS_DidWeb_URLConstruction(t *testing.T) {
	var got string
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = r.URL.String()
		return &http.Response{
			StatusCode: http.StatusNotFound,
			Body:       http.NoBody,
			Header:     make(http.Header),
		}, nil
	})
	c := NewClient(&http.Client{Transport: rt, Timeout: 1 * time.Second}, "", DefaultTimeout)
	_, _ = c.ResolvePDS(context.Background(), "did:web:example.com")
	if got != "https://example.com/.well-known/did.json" {
		t.Errorf("did:web URL = %q, want https://example.com/.well-known/did.json", got)
	}
	got = ""
	_, _ = c.ResolvePDS(context.Background(), "did:web:example.com:user:alice")
	if got != "https://example.com/user/alice/.well-known/did.json" {
		t.Errorf("did:web path URL = %q, want https://example.com/user/alice/.well-known/did.json", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestResolvePDS_RejectsUnsupportedDIDMethod(t *testing.T) {
	c := NewClient(http.DefaultClient, "https://plc.directory", DefaultTimeout)
	if _, err := c.ResolvePDS(context.Background(), "did:key:zQ3sh..."); err == nil {
		t.Errorf("ResolvePDS(did:key:...) must return an error for unsupported method")
	}
}
