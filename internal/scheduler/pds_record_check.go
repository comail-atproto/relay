// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	neturl "net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// pdsAttestationCollection is the lexicon collection that holds member
// domain attestations — the same collection the jetstream consumer
// filters on and the bootstrap endpoint lists from the PDS.
const pdsAttestationCollection = "email.atmos.attestation"

// PDSRecordChecker checks that stored attestations still exist in their PDS,
// catching deletions missed by event or revocation delivery. Only an HTTP 400
// RecordNotFound response removes the attestation and reconciles its labels.
// Network errors, repository-level errors and other responses preserve labels.
//
// Only did:plc rows with a record key are checked. DID-document endpoints are
// untrusted: the injected PDS client must enforce SSRF restrictions at dial
// time. The HTTPS preflight here does not replace that guard.
type PDSRecordChecker struct {
	manager *label.Manager
	store   *store.Store

	// plcClient talks to the trusted PLC directory; pdsClient talks to
	// whatever endpoint the DID document advertises and must be
	// SSRF-guarded by the caller.
	plcClient *http.Client
	pdsClient *http.Client
	plcURL    string

	interval time.Duration
	delay    time.Duration

	// Atomic counters exposed via Stats() for observability.
	checksPresent atomic.Int64
	checksGone    atomic.Int64
	checksErr     atomic.Int64
	checksSkipped atomic.Int64
	lastRunUnix   atomic.Int64 // Unix seconds; 0 if never run
}

// PDSRecordStats is a snapshot of the checker's counters.
type PDSRecordStats struct {
	ChecksPresent int64
	ChecksGone    int64
	ChecksErr     int64
	ChecksSkipped int64
	LastRunAt     time.Time // zero value if never run
}

// NewPDSRecordChecker constructs a checker.
//
// plcURL: e.g. "https://plc.directory" (no trailing slash); tests inject
// an httptest.Server URL. pdsClient is the client used for the
// attacker-controllable PDS endpoints — production callers MUST pass the
// SSRF-guarded client (ssrfguard.NewClient). interval is the full-pass
// cadence; requestDelay is the fair-use gap between network checks within
// a single pass.
func NewPDSRecordChecker(manager *label.Manager, st *store.Store, plcURL string, pdsClient *http.Client, interval, requestDelay time.Duration) *PDSRecordChecker {
	return &PDSRecordChecker{
		manager:   manager,
		store:     st,
		plcClient: &http.Client{Timeout: 30 * time.Second},
		pdsClient: pdsClient,
		plcURL:    strings.TrimRight(plcURL, "/"),
		interval:  interval,
		delay:     requestDelay,
	}
}

// Run starts the periodic loop. Blocks until ctx is cancelled. Returns
// ctx.Err() on cancellation; logs (does not return) per-pass errors.
func (p *PDSRecordChecker) Run(ctx context.Context) error {
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := p.RunOnce(ctx); err != nil {
				log.Printf("pds-recheck: pass error: %v", err)
			}
		}
	}
}

// RunOnce executes a single pass over every attestation row. Per-row
// failures are logged and counted; only outermost fatal errors (store
// unavailable) bubble up, matching the tombstone checker's robustness —
// a single unreachable PDS must not abort the whole sweep. There is no
// in-pass retry: an erroring row is simply re-checked on the next pass.
func (p *PDSRecordChecker) RunOnce(ctx context.Context) error {
	defer p.lastRunUnix.Store(time.Now().Unix())

	atts, err := p.store.ListAttestations(ctx)
	if err != nil {
		return fmt.Errorf("list attestations: %w", err)
	}

	// PDS resolution is cached per DID within the pass so a multi-domain
	// member costs one PLC lookup, not one per attestation row.
	type resolution struct {
		url string
		err error
	}
	pdsByDID := make(map[string]resolution)

	for i := range atts {
		att := &atts[i]
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		// Skips make no network request, so no fair-use delay either.
		if att.RKey == "" || !strings.HasPrefix(att.DID, "did:plc:") {
			p.checksSkipped.Add(1)
			continue
		}

		res, ok := pdsByDID[att.DID]
		if !ok {
			url, rerr := resolvePDSEndpoint(ctx, p.plcClient, p.plcURL, att.DID)
			if rerr == nil {
				rerr = validateHTTPSURL(url)
			}
			res = resolution{url: url, err: rerr}
			pdsByDID[att.DID] = res
		}

		if res.err != nil {
			p.checksErr.Add(1)
			log.Printf("pds-recheck: resolve PDS for did_hash=%s: %v", loghash.ForLog(att.DID), res.err)
		} else {
			status, cerr := p.checkRecord(ctx, res.url, att.DID, att.RKey)
			switch {
			case cerr != nil:
				p.checksErr.Add(1)
				log.Printf("pds-recheck: check did_hash=%s/%s: %v", loghash.ForLog(att.DID), att.Domain, cerr)
			case status == recordGone:
				p.checksGone.Add(1)
				log.Printf("pds-recheck: record gone for did_hash=%s/%s (rkey=%s) — dropping attestation and reconciling labels",
					loghash.ForLog(att.DID), att.Domain, att.RKey)
				if derr := p.dropAttestation(ctx, att); derr != nil {
					log.Printf("pds-recheck: drop did_hash=%s/%s: %v", loghash.ForLog(att.DID), att.Domain, derr)
				}
			default:
				p.checksPresent.Add(1)
			}
		}

		// Fair-use delay between network checks within a pass.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.delay):
		}
	}

	return nil
}

// dropAttestation removes the stale attestation row and reconciles the
// DID's labels — exactly the path a jetstream delete event for the same
// record takes (cmd/labeler handleAttestation, "delete" case). The
// desired-vs-active diff in ReconcileLabels negates the labels only when
// no remaining verified attestation supports them, so multi-domain
// members keep their label while another domain is still attested.
func (p *PDSRecordChecker) dropAttestation(ctx context.Context, att *store.Attestation) error {
	if err := p.store.DeleteAttestationByRKey(ctx, att.DID, att.RKey); err != nil {
		return fmt.Errorf("delete attestation: %w", err)
	}
	return p.manager.ReconcileLabels(ctx, att.DID)
}

type recordStatus int

const (
	recordPresent recordStatus = iota
	recordGone
)

// checkRecord issues a single com.atproto.repo.getRecord lookup. Returns:
//   - (recordPresent, nil) on HTTP 200
//   - (recordGone, nil)    on HTTP 400 whose XRPC error name is exactly
//     "RecordNotFound" — the PDS's authoritative
//     "this record does not exist" signal
//   - (_, err)             on anything else: network error, 5xx, non-400
//     status, or a 400 carrying any other error
//     name (InvalidRequest, RepoNotFound, repo
//     takedown/deactivation states, API drift)
//
// Repo-level states are deliberately NOT treated as revocations here —
// account lifecycle is the PLC tombstone checker's job, and labels must
// not come down on ambiguous signals.
func (p *PDSRecordChecker) checkRecord(ctx context.Context, pdsURL, did, rkey string) (recordStatus, error) {
	u := pdsURL + "/xrpc/com.atproto.repo.getRecord?" + neturl.Values{
		"repo":       {did},
		"collection": {pdsAttestationCollection},
		"rkey":       {rkey},
	}.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", "comail-labeler/1 (+https://atmospheremail.com)")

	resp, err := p.pdsClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("getRecord: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	switch resp.StatusCode {
	case http.StatusOK:
		return recordPresent, nil
	case http.StatusBadRequest:
		var xrpcErr struct {
			Error string `json:"error"`
		}
		if jerr := json.Unmarshal(body, &xrpcErr); jerr == nil && xrpcErr.Error == "RecordNotFound" {
			return recordGone, nil
		}
		return 0, fmt.Errorf("getRecord returned 400 with error %q (not RecordNotFound)", xrpcErrName(body))
	default:
		return 0, fmt.Errorf("getRecord returned status %d", resp.StatusCode)
	}
}

// xrpcErrName extracts the XRPC error name from a response body for log
// messages; returns "<unparseable>" when the body isn't the standard
// error shape so logs never echo raw response bytes.
func xrpcErrName(body []byte) string {
	var xrpcErr struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &xrpcErr); err != nil || xrpcErr.Error == "" {
		return "<unparseable>"
	}
	return xrpcErr.Error
}

// validateHTTPSURL is the cheap pre-flight on a PDS endpoint from an
// untrusted DID document: scheme must be https and host non-empty. The
// real SSRF defense is the dialer-level guard on the injected pdsClient.
func validateHTTPSURL(raw string) error {
	u, err := neturl.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid PDS URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("PDS URL scheme %q not allowed, must be https", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("PDS URL has empty host")
	}
	return nil
}

// resolvePDSEndpoint resolves a DID to its #atproto_pds service endpoint
// via the PLC directory (same shape as cmd/labeler's resolvePDS).
func resolvePDSEndpoint(ctx context.Context, client *http.Client, plcURL, did string) (string, error) {
	u := plcURL + "/" + neturl.PathEscape(did)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "comail-labeler/1 (+https://atmospheremail.com)")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("plc lookup: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("plc lookup: status %d", resp.StatusCode)
	}

	var doc struct {
		Service []struct {
			ID              string `json:"id"`
			Type            string `json:"type"`
			ServiceEndpoint string `json:"serviceEndpoint"`
		} `json:"service"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return "", fmt.Errorf("plc decode: %w", err)
	}

	for _, svc := range doc.Service {
		if svc.ID == "#atproto_pds" {
			return svc.ServiceEndpoint, nil
		}
	}
	return "", fmt.Errorf("no PDS service in DID document")
}

// Stats returns a snapshot of the checker's counters.
func (p *PDSRecordChecker) Stats() PDSRecordStats {
	last := p.lastRunUnix.Load()
	var when time.Time
	if last > 0 {
		when = time.Unix(last, 0).UTC()
	}
	return PDSRecordStats{
		ChecksPresent: p.checksPresent.Load(),
		ChecksGone:    p.checksGone.Load(),
		ChecksErr:     p.checksErr.Load(),
		ChecksSkipped: p.checksSkipped.Load(),
		LastRunAt:     when,
	}
}
