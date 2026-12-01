// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Seed contact_email with a unique sentinel and check captured logs, metrics,
// HTTP responses, lookup errors, and the serialized member for leaks. The
// positive control confirms the decrypted sentinel is present in storage.
// This harness covers sending and lookup; it does not exercise inbound SMTP,
// bounce processing, or feedback reports.

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

type piiCanaryRig struct {
	*sendAPITestRig

	sentinel string
	logBuf   *bytes.Buffer
	registry *prometheus.Registry

	// Keep channel labels so failures identify the source of a leak.
	channelObservations []observation
}

type observation struct {
	channel string
	data    string
}

// Seed through EnrollMember to exercise contact-email storage. This rig changes
// the process-wide logger and restores its previous settings on cleanup; do
// not run tests that use this logger concurrently.
func newPIICanaryRig(t *testing.T, modes ...relaystore.PIIMode) *piiCanaryRig {
	t.Helper()

	// Use a random suffix and the reserved .invalid domain for the canary address.
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	sentinel := fmt.Sprintf("pii-canary-%s@test.invalid", hex.EncodeToString(nonce[:]))

	var store *relaystore.Store
	var err error
	if len(modes) == 0 {
		store, err = preparedCommandStore(t)
	} else {
		key := make(relaystore.PIIKey, 32)
		if _, err = rand.Read(key); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "canary.sqlite")
		store, err = relaystoretest.OpenPathWithOptions(t, path, key, relaystore.StoreOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err = store.Close(); err != nil {
			t.Fatal(err)
		}
		db, openErr := sql.Open("sqlite", path)
		if openErr != nil {
			t.Fatal(openErr)
		}
		_, err = relaystore.ReencryptPIIBatch(t.Context(), db, key, "bound", 1, true)
		if closeErr := db.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatal(err)
		}
		store, err = relaystoretest.OpenPathWithOptions(t, path, key, relaystore.StoreOptions{PIIMode: modes[0]})
	}
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const did = "did:plc:aaaaaaaaaaaaaaaavofm7sya"
	const domain = "canary.example.test"
	const apiKey = "test-api-key-not-a-real-token-32"

	hash, err := relay.HashAPIKey(apiKey)
	if err != nil {
		t.Fatalf("HashAPIKey: %v", err)
	}
	dkim, err := relay.GenerateDKIMKeys("atmos20260101")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	rsaBytes, err := x509.MarshalPKCS8PrivateKey(dkim.RSAPriv)
	if err != nil {
		t.Fatalf("marshal RSA: %v", err)
	}
	edBytes, err := x509.MarshalPKCS8PrivateKey(dkim.EdPriv)
	if err != nil {
		t.Fatalf("marshal Ed25519: %v", err)
	}

	if err := relaystoretest.EnrollMember(t.Context(), store, &relaystore.Member{
		DID:         did,
		Status:      relaystore.StatusActive,
		Plan:        "business",
		HourlyLimit: 100,
		DailyLimit:  1000,
	}, &relaystore.MemberDomain{
		DID:          did,
		Domain:       domain,
		APIKeyHash:   hash,
		DKIMRSAPriv:  rsaBytes,
		DKIMEdPriv:   edBytes,
		DKIMSelector: "atmos20260101",
		ContactEmail: sentinel,
	}); err != nil {
		t.Fatalf("EnrollMember: %v", err)
	}

	rig := &sendAPITestRig{
		h:      &submissionHandler{store: store, accounts: store, cfg: &RelayConfig{}},
		store:  store,
		did:    did,
		apiKey: apiKey,
		domain: domain,
	}

	logBuf := &bytes.Buffer{}
	prevWriter := log.Writer()
	prevFlags := log.Flags()
	prevPrefix := log.Prefix()
	log.SetOutput(logBuf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(prevWriter)
		log.SetFlags(prevFlags)
		log.SetPrefix(prevPrefix)
	})

	// Use a separate metrics registry to keep this test isolated.
	registry := prometheus.NewRegistry()
	metrics := relay.NewMetrics(registry)
	rig.h.metrics = metrics

	canary := &piiCanaryRig{
		sendAPITestRig: rig,
		sentinel:       sentinel,
		logBuf:         logBuf,
		registry:       registry,
	}
	return canary
}

func (c *piiCanaryRig) recordResponse(rec *httptest.ResponseRecorder) {
	c.channelObservations = append(c.channelObservations, observation{
		channel: "response_body",
		data:    rec.Body.String(),
	})
}

func (c *piiCanaryRig) recordError(label string, err error) {
	if err == nil {
		return
	}
	c.channelObservations = append(c.channelObservations, observation{
		channel: "error_string:" + label,
		data:    err.Error(),
	})
}

func (c *piiCanaryRig) scrapeMetrics(t *testing.T) string {
	t.Helper()
	handler := promhttp.HandlerFor(c.registry, promhttp.HandlerOpts{})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics handler returned %d", rec.Code)
	}
	return rec.Body.String()
}

func (c *piiCanaryRig) assertNoSentinelLeak(t *testing.T) {
	t.Helper()

	allObs := append([]observation(nil), c.channelObservations...)
	allObs = append(allObs,
		observation{channel: "log", data: c.logBuf.String()},
		observation{channel: "metrics", data: c.scrapeMetrics(t)},
	)

	leaked := false
	for _, obs := range allObs {
		idx := strings.Index(obs.data, c.sentinel)
		if idx == -1 {
			continue
		}
		leaked = true
		start := idx - 60
		if start < 0 {
			start = 0
		}
		end := idx + len(c.sentinel) + 60
		if end > len(obs.data) {
			end = len(obs.data)
		}
		excerpt := obs.data[start:end]
		// Redact the sentinel so a failed privacy check does not echo it into logs.
		excerpt = strings.ReplaceAll(excerpt, c.sentinel, "[REDACTED-SENTINEL]")
		t.Errorf("PII LEAK in channel %q at offset %d: %q", obs.channel, idx, excerpt)
	}
	if leaked {
		t.Fatalf("contact_email sentinel leaked into one or more observable channels — see errors above")
	}
}

// CI repeats the send-path canary with -count=10 -race to catch capture races.
func TestPIIDoesNotLeak_SendPath(t *testing.T) {
	canary := newPIICanaryRig(t)
	canary.withPipeline(t)

	// Exercise a successful send.
	{
		body := `{"from":"alice@` + canary.domain + `","to":"bob@example.test","subject":"hello","text":"world"}`
		rec := httptest.NewRecorder()
		canary.h.HandleSendAPI(rec, authedRequest(canary.sendAPITestRig, body))
		canary.recordResponse(rec)
		if rec.Code != http.StatusOK {
			t.Fatalf("happy path status = %d, body=%q", rec.Code, rec.Body.String())
		}
	}

	// Capture the unknown-member authentication response.
	{
		req := httptest.NewRequest(http.MethodPost,
			"/v1/send?did=did:plc:doesnotexist000000000000",
			strings.NewReader(`{"from":"x@x.test","to":"y@y.test","subject":"s","text":"t"}`))
		req.Header.Set("Authorization", "Bearer wrong-key")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		canary.h.HandleSendAPI(rec, req)
		canary.recordResponse(rec)
	}

	// Capture request validation failure.
	{
		body := `{"from":"alice@` + canary.domain + `","to":"bob@example.test","text":"no subject"}`
		rec := httptest.NewRecorder()
		canary.h.HandleSendAPI(rec, authedRequest(canary.sendAPITestRig, body))
		canary.recordResponse(rec)
	}

	// Capture lookup errors and the returned member representation.
	mwd, err := canary.h.Lookup(t.Context(), canary.did)
	canary.recordError("Lookup", err)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	// Include serialized member fields so accidental exposure is visible.
	if blob, jerr := json.Marshal(mwd); jerr == nil {
		canary.channelObservations = append(canary.channelObservations, observation{
			channel: "lookup_struct_json", data: string(blob),
		})
	}

	canary.assertNoSentinelLeak(t)
}

// A missing seed would make the leak check pass without exercising private data.
func TestPIIDoesNotLeak_LookupReturnsSentinel(t *testing.T) {
	canary := newPIICanaryRig(t)

	domains, err := canary.store.ListMemberDomains(t.Context(), canary.did)
	if err != nil {
		t.Fatalf("ListMemberDomains: %v", err)
	}
	found := false
	for _, d := range domains {
		if d.ContactEmail == canary.sentinel {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("sentinel %q not present on any seeded member_domain — "+
			"the canary's seed mechanism is broken, so a passing "+
			"TestPIIDoesNotLeak_SendPath proves nothing", canary.sentinel)
	}
}

func TestPIIDoesNotLeak_BoundSendPath(t *testing.T) {
	for _, mode := range []relaystore.PIIMode{relaystore.PIIModeBound, relaystore.PIIModeStrict} {
		t.Run(string(mode), func(t *testing.T) {
			canary := newPIICanaryRig(t, mode)
			domain, err := canary.store.GetMemberDomain(t.Context(), canary.domain)
			if err != nil || domain == nil || domain.ContactEmail != canary.sentinel {
				t.Fatalf("canary not readable: %v", err)
			}
			canary.withPipeline(t)
			body := `{"from":"alice@` + canary.domain + `","to":"bob@example.test","subject":"hello","text":"world"}`
			rec := httptest.NewRecorder()
			canary.h.HandleSendAPI(rec, authedRequest(canary.sendAPITestRig, body))
			canary.recordResponse(rec)
			if rec.Code != http.StatusOK {
				t.Fatalf("send status = %d, body=%q", rec.Code, rec.Body.String())
			}
			canary.assertNoSentinelLeak(t)
		})
	}
}
