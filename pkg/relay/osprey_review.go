// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

var ErrOspreyReviewConflict = errors.New("osprey evidence changed; reload before reviewing")

type OspreyReviewSnapshot struct {
	Revision      string
	ActiveLabels  []string
	ReviewEnabled bool
	Details       []OspreyLabelDetail
}

func (e *OspreyEnforcer) GetReviewSnapshot(ctx context.Context, did string, configured bool) (OspreyReviewSnapshot, error) {
	var result OspreyReviewSnapshot
	if e == nil {
		return result, ErrOspreyColdCache
	}
	u := e.apiURL + "/entities/labels?" + url.Values{"entity_type": {"SenderDID"}, "entity_id": {did}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return result, err
	}
	response, err := e.client.Do(req)
	if err != nil {
		return result, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return result, fmt.Errorf("osprey review snapshot unavailable: %d", response.StatusCode)
	}
	var body struct {
		Revision      string                      `json:"revision"`
		ReviewEnabled bool                        `json:"reviewEnabled"`
		Labels        map[string]ospreyLabelState `json:"labels"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&body); err != nil {
		return result, err
	}
	result.Revision = body.Revision
	result.ReviewEnabled = configured && body.ReviewEnabled && body.Revision != ""
	for label, state := range body.Labels {
		if detail, active := state.detail(label, time.Now()); active {
			result.ActiveLabels = append(result.ActiveLabels, label)
			result.Details = append(result.Details, detail)
		}
	}
	sort.Strings(result.ActiveLabels)
	sort.Slice(result.Details, func(i, j int) bool { return result.Details[i].Name < result.Details[j].Name })
	return result, nil
}

// beginReview fences the periodic snapshot while a review POST is in flight
// and leaves a durable dirty marker. The cache entry stays valid until the
// response proves a mutation: a definite rejection leaves it untouched.
func (e *OspreyEnforcer) beginReview(did string) error {
	e.snapshotMu.Lock()
	defer e.snapshotMu.Unlock()
	if err := e.markSnapshotDirtyLocked(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.reviewingDIDs == nil {
		e.reviewingDIDs = make(map[string]int)
	}
	e.reviewsInFlight++
	e.reviewingDIDs[did]++
	return nil
}

// endReview releases the in-flight fence. invalidate is false for a definite
// non-mutating response; otherwise it drops the cached entry and keeps the
// dirty marker so a refilled pre-clear snapshot cannot be restored.
func (e *OspreyEnforcer) endReview(did string, invalidate bool) error {
	e.snapshotMu.Lock()
	defer e.snapshotMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.reviewsInFlight > 0 {
		e.reviewsInFlight--
	}
	if e.reviewingDIDs[did] > 1 {
		e.reviewingDIDs[did]--
	} else {
		delete(e.reviewingDIDs, did)
	}
	if !invalidate {
		return nil
	}
	if err := e.markSnapshotDirtyLocked(); err != nil {
		return err
	}
	entry := e.cache[did]
	if entry == nil {
		entry = &ospreyEntry{}
	} else {
		copy := *entry
		entry = &copy
	}
	entry.complete = false
	entry.details = nil
	entry.labelExpires = nil
	entry.expiresAt = time.Time{}
	entry.revision++
	e.cache[did] = entry
	return nil
}

// OspreyReviewResult is label-api's review receipt. On an idempotent replay
// (changed=false) it carries the original reviewer's actor, reason,
// reviewedAt and prior label, so a retry can audit the first review instead
// of overwriting it with the retry caller's details.
type OspreyReviewResult struct {
	Changed    bool            `json:"changed"`
	Actor      string          `json:"actor,omitempty"`
	Reason     string          `json:"reason,omitempty"`
	ReviewedAt string          `json:"reviewedAt,omitempty"`
	PriorLabel json.RawMessage `json:"priorLabel,omitempty"`
}

func (e *OspreyEnforcer) ReviewLabel(ctx context.Context, did, label, revision, actor, reason, token string) (OspreyReviewResult, error) {
	var result OspreyReviewResult
	if e == nil || len(token) < 32 {
		return result, ErrOspreyColdCache
	}
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" || revision == "" || (label != "auto_suspended" && label != "domain_spray_suspended" && label != "burst_warming") {
		return result, fmt.Errorf("current evidence, actor and reason required")
	}
	if err := e.beginReview(did); err != nil {
		return result, err
	}
	body, err := json.Marshal(map[string]string{"did": did, "label": label, "revision": revision, "actor": actor, "reason": reason})
	if err != nil {
		_ = e.endReview(did, false)
		return result, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.apiURL+"/entities/labels/review", bytes.NewReader(body))
	if err != nil {
		_ = e.endReview(did, false)
		return result, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	response, err := e.client.Do(req)
	if err != nil {
		// The clear may have committed before the reply was lost, and a
		// concurrent lookup may have refilled the cache meanwhile. Invalidate
		// again so neither the refilled entry nor a pre-mutation snapshot can
		// resurrect the cleared label.
		if invErr := e.endReview(did, true); invErr != nil {
			return result, invErr
		}
		return result, err
	}
	defer response.Body.Close()
	// Only a definite rejection proves label-api did not mutate. A 503 counts
	// only when it says reviews are not configured; any other 503 (including
	// "review could not be saved" after a lost PostgreSQL commit reply) may
	// have committed, so it falls through to invalidate below.
	definite := false
	switch response.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
		http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusConflict:
		definite = true
	case http.StatusServiceUnavailable:
		body, _ := io.ReadAll(io.LimitReader(response.Body, 256))
		definite = strings.TrimSpace(string(body)) == "operator reviews are not configured"
	}
	if definite {
		if endErr := e.endReview(did, false); endErr != nil {
			return result, endErr
		}
		if response.StatusCode == http.StatusConflict {
			return result, ErrOspreyReviewConflict
		}
		return result, fmt.Errorf("osprey review unavailable: %d", response.StatusCode)
	}
	// A 200, an ambiguous 5xx, or a lost reply may have committed. Invalidate
	// even when the body fails to decode.
	if err := e.endReview(did, true); err != nil {
		return result, err
	}
	if response.StatusCode != http.StatusOK {
		return result, fmt.Errorf("osprey review unavailable: %d", response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&result); err != nil {
		return OspreyReviewResult{}, err
	}
	_, err = e.GetPolicyAuthoritative(ctx, did)
	return result, err
}
