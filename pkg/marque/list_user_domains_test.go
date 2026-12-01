// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeListPDS serves seeded listRecords responses and status overrides.
type fakeListPDS struct {
	server *httptest.Server
	// Keep raw JSON so fixtures can include malformed response bodies.
	rows        map[string]string
	statusByDID map[string]int
	hits        map[string]int
}

func newFakeListPDS(t *testing.T) *fakeListPDS {
	t.Helper()
	f := &fakeListPDS{
		rows:        map[string]string{},
		statusByDID: map[string]int{},
		hits:        map[string]int{},
	}
	f.server = httptest.NewServer(f.buildMux())
	t.Cleanup(f.server.Close)
	return f
}

// newFakeListPDSTLS supplies an HTTPS origin that ResolvePDS accepts.
// Use server.Client() to trust its test certificate.
func newFakeListPDSTLS(t *testing.T) *fakeListPDS {
	t.Helper()
	f := &fakeListPDS{
		rows:        map[string]string{},
		statusByDID: map[string]int{},
		hits:        map[string]int{},
	}
	f.server = httptest.NewTLSServer(f.buildMux())
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeListPDS) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/xrpc/com.atproto.repo.listRecords", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		repo := q.Get("repo")
		collection := q.Get("collection")
		f.hits[repo]++
		if collection != "at.marque.domain" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"records":[]}`))
			return
		}
		if status, ok := f.statusByDID[repo]; ok && status != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"InternalServerError","message":"boom"}`))
			return
		}
		body, ok := f.rows[repo]
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"records":[]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"records":` + body + `}`))
	})
	return mux
}

// seedDomains encodes listRecords entries with rkey equal to the domain.
func (f *fakeListPDS) seedDomains(did string, records []DomainRecord) error {
	entries := make([]map[string]any, 0, len(records))
	for _, r := range records {
		entries = append(entries, map[string]any{
			"uri":   fmt.Sprintf("at://%s/at.marque.domain/%s", did, r.Domain),
			"cid":   fmt.Sprintf("bafy-%s", r.Domain),
			"value": r,
		})
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	f.rows[did] = string(b)
	return nil
}

func TestListUserDomains_MultipleRecords(t *testing.T) {
	const did = "did:plc:listowner"
	pds := newFakeListPDS(t)
	want := []DomainRecord{
		{
			Type:         "at.marque.domain",
			Domain:       "first.example",
			Status:       "active",
			DNSSEC:       true,
			RegisteredAt: "2026-04-01T00:00:00Z",
		},
		{
			Type:   "at.marque.domain",
			Domain: "second.example",
			Status: "active",
			DNSSEC: false,
		},
		{
			Type:   "at.marque.domain",
			Domain: "third.example",
			Status: "pending",
		},
	}
	if err := pds.seedDomains(did, want); err != nil {
		t.Fatalf("seedDomains: %v", err)
	}

	c := NewClient(http.DefaultClient, "", 2*time.Second)
	got, err := c.ListUserDomains(context.Background(), did, pds.server.URL)
	if err != nil {
		t.Fatalf("ListUserDomains: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("ListUserDomains returned %d records, want %d (%+v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i].Domain != want[i].Domain {
			t.Errorf("record[%d].Domain = %q, want %q", i, got[i].Domain, want[i].Domain)
		}
		if got[i].Status != want[i].Status {
			t.Errorf("record[%d].Status = %q, want %q", i, got[i].Status, want[i].Status)
		}
	}
}

func TestListUserDomains_EmptyArrayIsEmptySlice(t *testing.T) {
	const did = "did:plc:emptyowner"
	pds := newFakeListPDS(t)

	c := NewClient(http.DefaultClient, "", 2*time.Second)
	got, err := c.ListUserDomains(context.Background(), did, pds.server.URL)
	if err != nil {
		t.Fatalf("ListUserDomains: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("ListUserDomains = %+v, want empty slice", got)
	}
}

func TestListUserDomains_PDSUnreachable_NoError(t *testing.T) {
	closed := httptest.NewServer(http.NewServeMux())
	url := closed.URL
	closed.Close()

	c := NewClient(&http.Client{Timeout: 500 * time.Millisecond}, "", 500*time.Millisecond)
	got, err := c.ListUserDomains(context.Background(),
		"did:plc:offline", url)
	if err != nil {
		t.Fatalf("ListUserDomains on unreachable PDS must NOT return error; got %v", err)
	}
	if len(got) != 0 {
		t.Errorf("ListUserDomains = %+v, want empty slice on unreachable PDS", got)
	}
}

func TestListUserDomains_404FromPDSReturnsEmpty(t *testing.T) {
	const did = "did:plc:fournotfound"
	pds := newFakeListPDS(t)
	pds.statusByDID[did] = http.StatusNotFound

	c := NewClient(http.DefaultClient, "", 2*time.Second)
	got, err := c.ListUserDomains(context.Background(), did, pds.server.URL)
	if err != nil {
		t.Fatalf("ListUserDomains on 404: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("ListUserDomains = %+v, want empty slice on 404", got)
	}
}

func TestListUserDomains_500FromPDSReturnsEmpty(t *testing.T) {
	const did = "did:plc:fivehundred"
	pds := newFakeListPDS(t)
	pds.statusByDID[did] = http.StatusInternalServerError

	c := NewClient(http.DefaultClient, "", 2*time.Second)
	got, err := c.ListUserDomains(context.Background(), did, pds.server.URL)
	if err != nil {
		t.Fatalf("ListUserDomains on 500: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("ListUserDomains = %+v, want empty slice on 500", got)
	}
}

func TestListUserDomains_MalformedJSONReturnsError(t *testing.T) {
	const did = "did:plc:malformed"
	pds := newFakeListPDS(t)
	pds.rows[did] = `not json at all`

	c := NewClient(http.DefaultClient, "", 2*time.Second)
	_, err := c.ListUserDomains(context.Background(), did, pds.server.URL)
	if err == nil {
		t.Fatal("ListUserDomains with malformed JSON returned nil error, want non-nil")
	}
}

func TestListUserDomains_RejectsBlankArgs(t *testing.T) {
	// Use a local PLC fixture so an empty PDS host cannot trigger external
	// resolution in this test.
	plc := newFakePLC(t)
	c := NewClient(http.DefaultClient, plc.server.URL, DefaultTimeout)
	if _, err := c.ListUserDomains(context.Background(), "", "https://pds.test"); err == nil {
		t.Errorf("ListUserDomains with empty DID should return an error")
	}
	if _, err := c.ListUserDomains(context.Background(), "did:plc:x", ""); err == nil {
		t.Errorf("ListUserDomains with empty pdsHost should return an error")
	}
}

func TestListUserDomains_ResolvesViaPLCWhenPDSHostEmpty(t *testing.T) {
	// Trust the PDS test certificate while resolving through the local PLC.
	const did = "did:plc:resolvethendlist"
	pds := newFakeListPDSTLS(t)
	if err := pds.seedDomains(did, []DomainRecord{{Type: "at.marque.domain", Domain: "resolved.example", Status: "active"}}); err != nil {
		t.Fatalf("seedDomains: %v", err)
	}
	plc := newFakePLC(t)
	plc.docs[did] = pds.server.URL

	c := NewClient(pds.server.Client(), plc.server.URL, 2*time.Second)
	got, err := c.ListUserDomains(context.Background(), did, "")
	if err != nil {
		t.Fatalf("ListUserDomains via PLC: %v", err)
	}
	if len(got) != 1 || got[0].Domain != "resolved.example" {
		t.Errorf("ListUserDomains via PLC = %+v, want one record for resolved.example", got)
	}
}

func TestListUserDomains_SendsCorrectQueryParams(t *testing.T) {
	const did = "did:plc:queryparams"
	var seenURL string
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenURL = r.URL.String()
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       http.NoBody,
			Header:     make(http.Header),
		}, nil
	})

	c := NewClient(&http.Client{Transport: rt, Timeout: 1 * time.Second}, "", DefaultTimeout)
	_, _ = c.ListUserDomains(context.Background(), did, "https://pds.test")
	if !strings.Contains(seenURL, "/xrpc/com.atproto.repo.listRecords") {
		t.Errorf("URL path = %q, want it to hit com.atproto.repo.listRecords", seenURL)
	}
	// Accept both raw and percent-encoded colons in the repo query value.
	if !strings.Contains(seenURL, "repo="+did) && !strings.Contains(seenURL, "repo="+strings.ReplaceAll(did, ":", "%3A")) {
		t.Errorf("URL = %q, want repo=%s (raw or %%3A-encoded)", seenURL, did)
	}
	if !strings.Contains(seenURL, "collection=at.marque.domain") {
		t.Errorf("URL = %q, want collection=at.marque.domain", seenURL)
	}
}
