// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	neturl "net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/internal/jetstream"
	"github.com/comail-atproto/comail-relay/internal/store"
)

// bootstrapValidDID matches did:plc (base32-lower, 24 chars) and did:web formats.
var bootstrapValidDID = regexp.MustCompile(`^(did:plc:[a-z2-7]{24}|did:web:[a-zA-Z0-9._:%-]+)$`)

// bootstrapper handles POST /admin/bootstrap requests to backfill attestation
// records that were created before the labeler connected to Jetstream.
//
// client uses the configured PLC directory URL. pdsClient uses URLs from
// untrusted DID documents and must enforce SSRF protection at dial time.
type bootstrapper struct {
	client     *http.Client
	pdsClient  *http.Client
	plcURL     string
	fixture    *privateFixtureIdentity
	adminToken string
	onAtt      func(jetstream.ReceivedAttestation) error
	// Check revocation before onAtt so the response reports skipped records.
	// The insert trigger also blocks attestations from revoked DIDs.
	store *store.Store

	// Per-DID rate limiting: one bootstrap per DID per 5 minutes
	mu       sync.Mutex
	lastCall map[string]time.Time
}

type bootstrapResponse struct {
	DID       string   `json:"did"`
	Processed int      `json:"processed"`
	Domains   []string `json:"domains"`
	Errors    []string `json:"errors,omitempty"`
}

func (b *bootstrapper) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if b.adminToken != "" {
		provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(provided), []byte(b.adminToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	did := r.URL.Query().Get("did")
	if did == "" || !bootstrapValidDID.MatchString(did) {
		http.Error(w, "valid did parameter required", http.StatusBadRequest)
		return
	}

	if !b.allowDID(did) {
		http.Error(w, "rate limited — try again later", http.StatusTooManyRequests)
		return
	}

	ctx := r.Context()

	pdsURL, err := b.resolvePDS(ctx, did)
	if err != nil {
		log.Printf("bootstrap: resolve PDS for %s: %v", did, err)
		http.Error(w, "failed to resolve PDS for DID", http.StatusBadGateway)
		return
	}

	// The public client also checks the resolved address. The private client
	// can reach only its configured PDS through the fixture socket.
	if err := validatePDSURL(pdsURL); err != nil {
		log.Printf("bootstrap: rejected PDS URL for %s: %s → %v", did, pdsURL, err)
		http.Error(w, "invalid PDS endpoint for DID", http.StatusBadGateway)
		return
	}

	atts, err := fetchAttestations(ctx, b.pdsClient, pdsURL, did)
	if err != nil {
		log.Printf("bootstrap: fetch attestations for %s: %v", did, err)
		http.Error(w, "failed to fetch attestations from PDS", http.StatusBadGateway)
		return
	}

	if len(atts) == 0 {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(bootstrapResponse{DID: did})
		return
	}

	// A PDS may retain records for a revoked DID. Skip them with an explicit
	// response error rather than reporting successful processing.
	var domains []string
	var errors []string
	processed := 0
	revokedSkipped := 0
	for _, att := range atts {
		if rev, rerr := b.store.IsRevoked(ctx, att.DID); rerr != nil {
			log.Printf("bootstrap: revoked-check %s/%s: %v", att.DID, att.Domain, rerr)
			errors = append(errors, fmt.Sprintf("%s: revoked check failed", att.Domain))
			continue
		} else if rev {
			revokedSkipped++
			log.Printf("bootstrap: skipping revoked attestation %s/%s (rkey=%s)", att.DID, att.Domain, att.RKey)
			errors = append(errors, fmt.Sprintf("%s: did revoked", att.Domain))
			continue
		}
		if err := b.onAtt(att); err != nil {
			log.Printf("bootstrap: process %s/%s: %v", did, att.Domain, err)
			errors = append(errors, fmt.Sprintf("%s: processing failed", att.Domain))
			continue
		}
		domains = append(domains, att.Domain)
		processed++
		log.Printf("bootstrap: processed attestation %s/%s (rkey=%s)", did, att.Domain, att.RKey)
	}
	if revokedSkipped > 0 {
		log.Printf("bootstrap: did=%s skipped_revoked=%d", did, revokedSkipped)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(bootstrapResponse{
		DID:       did,
		Processed: processed,
		Domains:   domains,
		Errors:    errors,
	})
}

// allowDID enforces a per-DID cooldown of 5 minutes between bootstrap calls.
func (b *bootstrapper) allowDID(did string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.lastCall == nil {
		b.lastCall = make(map[string]time.Time)
	}

	now := time.Now()
	if last, ok := b.lastCall[did]; ok && now.Sub(last) < 5*time.Minute {
		return false
	}
	b.lastCall[did] = now

	// Periodic cleanup of stale entries
	if len(b.lastCall) > 100 {
		cutoff := now.Add(-10 * time.Minute)
		for d, t := range b.lastCall {
			if t.Before(cutoff) {
				delete(b.lastCall, d)
			}
		}
	}

	return true
}

// validatePDSURL requires HTTPS and a non-empty host before any network request.
// It does not check IP addresses: pdsClient's dial guard checks the resolved
// destination before connecting so DNS rebinding cannot bypass the SSRF guard.
func validatePDSURL(raw string) error {
	u, err := neturl.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("scheme %q not allowed, must be https", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("empty host")
	}
	return nil
}

func (b *bootstrapper) resolvePDS(ctx context.Context, did string) (string, error) {
	if b.fixture != nil {
		return b.fixture.resolvePDS(ctx, did)
	}
	return resolvePDS(ctx, b.client, b.plcURL, did)
}

// resolvePDS resolves a DID to its PDS endpoint via the PLC directory.
func resolvePDS(ctx context.Context, client *http.Client, plcURL, did string) (string, error) {
	u := plcURL + "/" + neturl.PathEscape(did)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("plc lookup %s: %w", did, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("plc lookup %s: status %d", did, resp.StatusCode)
	}

	var doc struct {
		Service []struct {
			ID              string `json:"id"`
			Type            string `json:"type"`
			ServiceEndpoint string `json:"serviceEndpoint"`
		} `json:"service"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return "", fmt.Errorf("plc decode %s: %w", did, err)
	}

	for _, svc := range doc.Service {
		if svc.ID == "#atproto_pds" {
			return svc.ServiceEndpoint, nil
		}
	}
	return "", fmt.Errorf("no PDS service found for %s", did)
}

// listRecordsResponse holds the response from com.atproto.repo.listRecords.
type listRecordsResponse struct {
	Records []listRecord `json:"records"`
	Cursor  string       `json:"cursor,omitempty"`
}

type listRecord struct {
	URI   string          `json:"uri"`
	CID   string          `json:"cid"`
	Value json.RawMessage `json:"value"`
}

// fetchAttestations fetches all email.atmos.attestation records for a DID from their PDS.
func fetchAttestations(ctx context.Context, client *http.Client, pdsURL, did string) ([]jetstream.ReceivedAttestation, error) {
	u := pdsURL + "/xrpc/com.atproto.repo.listRecords?" + neturl.Values{
		"repo":       {did},
		"collection": {"email.atmos.attestation"},
	}.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("listRecords %s: %w", did, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("listRecords %s: status %d", did, resp.StatusCode)
	}

	var result listRecordsResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode listRecords: %w", err)
	}

	var atts []jetstream.ReceivedAttestation
	for _, rec := range result.Records {
		var att jetstream.Attestation
		if err := json.Unmarshal(rec.Value, &att); err != nil {
			log.Printf("bootstrap: skip malformed record %s: %v", rec.URI, err)
			continue
		}

		atts = append(atts, jetstream.ReceivedAttestation{
			DID:           did,
			RKey:          extractRKey(rec.URI),
			Domain:        att.Domain,
			DKIMSelectors: att.DKIMSelectors,
			RelayMember:   att.RelayMember,
			CreatedAt:     att.CreatedAt,
			Operation:     "create",
		})
	}
	return atts, nil
}

// extractRKey extracts the record key (last path segment) from an AT-URI.
func extractRKey(atURI string) string {
	if atURI == "" {
		return ""
	}
	parts := strings.Split(atURI, "/")
	return parts[len(parts)-1]
}
