// SPDX-License-Identifier: AGPL-3.0-or-later

package scheduler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/comail-atproto/comail-relay/internal/label"
	"github.com/comail-atproto/comail-relay/internal/store"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// TombstoneChecker checks labeled did:plc identities in the PLC directory.
// HTTP 410 negates their labels; other failures preserve labels. DNS checks
// alone cannot detect retired identities while cached domain records still pass.
// did:web identities are skipped. Request spacing limits directory traffic.
type TombstoneChecker struct {
	manager  *label.Manager
	store    *store.Store
	client   *http.Client
	plcURL   string
	interval time.Duration
	delay    time.Duration

	// Atomic counters exposed via Stats() — read by the labeler's
	// /metrics handler. Names match the Prometheus convention used by
	// the rest of the codebase.
	checksOK         atomic.Int64
	checksTombstoned atomic.Int64
	checksErr        atomic.Int64
	lastRunUnix      atomic.Int64 // Unix seconds; 0 if never run
}

// TombstoneStats is a snapshot of the checker's counters for observability.
type TombstoneStats struct {
	ChecksOK         int64
	ChecksTombstoned int64
	ChecksErr        int64
	LastRunAt        time.Time // zero value if never run
}

// NewTombstoneChecker constructs a checker.
//
// plcURL: e.g. "https://plc.directory" (no trailing slash). Tests inject
// an httptest.Server URL.
// interval: how often to run the full pass. 24h is sensible for production.
// requestDelay: minimum gap between PLC requests within a single pass,
// for fair-use compliance. 500ms = 2 req/s.
func NewTombstoneChecker(manager *label.Manager, st *store.Store, plcURL string, interval, requestDelay time.Duration) *TombstoneChecker {
	return &TombstoneChecker{
		manager:  manager,
		store:    st,
		client:   &http.Client{Timeout: 30 * time.Second},
		plcURL:   strings.TrimRight(plcURL, "/"),
		interval: interval,
		delay:    requestDelay,
	}
}

// Run starts the periodic loop. Blocks until ctx is cancelled. Returns
// ctx.Err() on cancellation; logs (does not return) per-pass errors.
func (t *TombstoneChecker) Run(ctx context.Context) error {
	ticker := time.NewTicker(t.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := t.RunOnce(ctx); err != nil {
				log.Printf("plc-tombstone: pass error: %v", err)
			}
		}
	}
}

// RunOnce executes a single pass over all labeled did:plc DIDs.
//
// Errors at the per-DID level are logged and counted; only outermost
// fatal errors (e.g. store unavailable) bubble up. This matches the
// reverify scheduler's robustness: a transient PLC outage on one DID
// shouldn't abort the whole sweep.
func (t *TombstoneChecker) RunOnce(ctx context.Context) error {
	defer t.lastRunUnix.Store(time.Now().Unix())

	atts, err := t.store.ListAttestations(ctx)
	if err != nil {
		return fmt.Errorf("list attestations: %w", err)
	}

	// Distinct did:plc set. did:web is skipped — see package doc.
	seen := make(map[string]struct{}, len(atts))
	for _, a := range atts {
		if !strings.HasPrefix(a.DID, "did:plc:") {
			continue
		}
		seen[a.DID] = struct{}{}
	}

	for did := range seen {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		status, err := t.checkDID(ctx, did)
		switch {
		case err != nil:
			t.checksErr.Add(1)
			log.Printf("plc-tombstone: check did_hash=%s: %v", loghash.ForLog(did), err)
		case status == statusTombstoned:
			t.checksTombstoned.Add(1)
			log.Printf("plc-tombstone: detected tombstone did_hash=%s — negating all labels", loghash.ForLog(did))
			if err := t.manager.NegateAllLabelsForDID(ctx, did, "plc_tombstone"); err != nil {
				log.Printf("plc-tombstone: negate did_hash=%s: %v", loghash.ForLog(did), err)
			}
		default:
			t.checksOK.Add(1)
		}

		// Fair-use rate limit between PLC requests. Skipped on the
		// last DID via the loop's natural exit.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(t.delay):
		}
	}

	return nil
}

type plcStatus int

const (
	statusOK plcStatus = iota
	statusTombstoned
)

// checkDID issues a single PLC lookup for the given DID. Returns:
//   - (statusOK, nil)         on HTTP 200
//   - (statusTombstoned, nil) on HTTP 410 Gone (the canonical PLC
//     tombstone signal — the directory returns
//     410 with a body containing the tombstone
//     op for any DID that's been retired)
//   - (_, err)                on network error, 5xx after retries, or
//     unexpected status code
//
// 4xx (other than 410) is reported as an error rather than treated as
// tombstone — those usually indicate a malformed DID or a PLC API change
// rather than a real deactivation, and labels should NOT come down on
// guesses.
func (t *TombstoneChecker) checkDID(ctx context.Context, did string) (plcStatus, error) {
	const maxAttempts = 3
	backoff := 1 * time.Second

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.plcURL+"/"+url.PathEscape(did), nil)
		if err != nil {
			return 0, fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("User-Agent", "comail-labeler/1 (+https://atmospheremail.com)")

		resp, err := t.client.Do(req)
		if err != nil {
			lastErr = err
			if attempt < maxAttempts {
				select {
				case <-ctx.Done():
					return 0, ctx.Err()
				case <-time.After(backoff):
					backoff *= 2
					continue
				}
			}
			return 0, fmt.Errorf("after %d attempts: %w", maxAttempts, lastErr)
		}

		// Drain + close body even when we're going to discard.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		switch resp.StatusCode {
		case http.StatusOK:
			return statusOK, nil
		case http.StatusGone:
			return statusTombstoned, nil
		default:
			if resp.StatusCode >= 500 && attempt < maxAttempts {
				select {
				case <-ctx.Done():
					return 0, ctx.Err()
				case <-time.After(backoff):
					backoff *= 2
					continue
				}
			}
			return 0, fmt.Errorf("plc returned status %d", resp.StatusCode)
		}
	}
	return 0, errors.New("unreachable")
}

// Stats returns a snapshot of the checker's counters for the
// labeler's /metrics endpoint.
func (t *TombstoneChecker) Stats() TombstoneStats {
	last := t.lastRunUnix.Load()
	var when time.Time
	if last > 0 {
		when = time.Unix(last, 0).UTC()
	}
	return TombstoneStats{
		ChecksOK:         t.checksOK.Load(),
		ChecksTombstoned: t.checksTombstoned.Load(),
		ChecksErr:        t.checksErr.Load(),
		LastRunAt:        when,
	}
}
