// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Accounts returns at most 64 settled IDs per payer in a budget
// snapshot, so a settlement post must carry at most 64 events: if the
// reply is lost after Accounts commits the debits, the snapshot can
// still reconcile every one of them in the same transaction that
// installs the reduced balance.
const creditSettlementBatchSize = 64

type CreditBillingWorker struct {
	store        *relaystore.Store
	origin       string
	token        string
	pollInterval time.Duration
	client       *http.Client
	// mu serializes settlement HTTP calls with budget polls. A poll must
	// never observe a budget that already includes an in-flight Accounts
	// debit while the local usage row is still pending, or Relay would
	// subtract the same charge twice.
	mu sync.Mutex
	// nextExpiresAt is the expiry stored by the last successful poll. The
	// poll loop wakes at it because Accounts clamps it to a sender's bucket
	// or grant expiry, which can be far below the configured interval.
	nextExpiresAt time.Time
}

func NewCreditBillingWorker(store *relaystore.Store, origin, token string, pollInterval time.Duration) (*CreditBillingWorker, error) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
		u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("billing URL must be an HTTP(S) origin")
	}
	if strings.TrimSpace(token) == "" || pollInterval <= 0 {
		return nil, errors.New("billing requires a bearer token and a positive poll interval")
	}
	return &CreditBillingWorker{
		store: store, origin: strings.TrimSuffix(u.String(), "/"), token: token, pollInterval: pollInterval,
		client: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Run polls the budget feed and retries settlements. The two loops stay
// serialized by the worker mutex, and each poll first runs pending
// settlements to a recorded receipt before fetching fresh budgets.
func (w *CreditBillingWorker) Run(ctx context.Context) {
	var workers sync.WaitGroup
	workers.Go(func() { w.runBudgetPoll(ctx) })
	workers.Go(func() { runCreditBillingLoop(ctx, "usage_settlement", time.Second, w.settle) })
	workers.Wait()
}

// runBudgetPoll is runCreditBillingLoop with a poll-interval cap: after a
// successful poll it wakes at the snapshot's expiry when that is sooner, so
// a bucket or grant expiring between polls is refreshed on time.
func (w *CreditBillingWorker) runBudgetPoll(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	backoff := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		var delay time.Duration
		if err := w.refresh(ctx); err != nil && ctx.Err() == nil {
			log.Printf("credit_billing.budget_poll: %v", err)
			delay = backoff
			backoff = min(backoff*2, time.Minute)
		} else {
			backoff = time.Second
			delay = w.pollDelay()
		}
		timer.Reset(delay)
	}
}

// pollDelay waits for the sooner of the poll interval and the stored
// snapshot expiry. An expiry already in the past retries after a bounded
// backoff instead of busy-spinning on an Accounts timestamp that never moves
// forward.
func (w *CreditBillingWorker) pollDelay() time.Duration {
	w.mu.Lock()
	expiresAt := w.nextExpiresAt
	w.mu.Unlock()
	if expiresAt.IsZero() {
		return w.pollInterval
	}
	remaining := time.Until(expiresAt)
	if remaining <= 0 {
		return min(w.pollInterval, time.Second)
	}
	return min(w.pollInterval, max(remaining, 10*time.Millisecond))
}

func runCreditBillingLoop(ctx context.Context, action string, interval time.Duration, run func(context.Context) error) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	backoff := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		delay := interval
		if err := run(ctx); err != nil && ctx.Err() == nil {
			log.Printf("credit_billing.%s: %v", action, err)
			delay = backoff
			backoff = min(backoff*2, time.Minute)
		} else {
			backoff = time.Second
		}
		timer.Reset(delay)
	}
}

func (w *CreditBillingWorker) refresh(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Settle at most one pending batch before polling, while holding
	// the lock across the poll and snapshot replacement. If the
	// settlement reply was lost after Accounts committed the debit, the
	// snapshot's settledUsageIDs reconcile the local row in the same
	// transaction that installs the reduced balance (see
	// ReplaceCreditBudgets). Once that row ages out of Accounts' ID
	// window it stays pinned and is marked ambiguous instead: budget
	// checks defer retryably until the usage endpoint recovers and
	// acknowledges or rejects it, so a funded sender is never bounced
	// as unfunded and its credit is never spent twice.
	//
	// One batch bounds how long the poll waits: a large backlog is
	// drained by settle's own loop, which releases the lock between
	// batches, so 4,096 pending events cannot hold the lock long enough
	// for the cached budget to expire before the next poll.
	if _, err := w.settleOneBatchLocked(ctx); err != nil && ctx.Err() == nil {
		log.Printf("credit_billing.usage_settlement_before_poll: %v", err)
	}
	return w.refreshLocked(ctx)
}

func (w *CreditBillingWorker) refreshLocked(ctx context.Context) error {
	var snapshot relaystore.CreditBudgetSnapshot
	data := struct {
		*relaystore.CreditBudgetSnapshot
		EnforcementActive *bool  `json:"enforcementActive"`
		Revision          *int64 `json:"revision"`
	}{CreditBudgetSnapshot: &snapshot}
	if err := w.request(ctx, http.MethodGet, "/internal/relay/billing/budgets", nil, &data); err != nil {
		w.recordPollFailure(ctx)
		return err
	}
	if data.EnforcementActive == nil || data.Revision == nil || snapshot.Accounts == nil {
		w.recordPollFailure(ctx)
		return errors.New("incomplete credit budget snapshot")
	}
	snapshot.EnforcementActive = *data.EnforcementActive
	snapshot.Revision = *data.Revision
	// Validate the Accounts payload here so an invalid snapshot still records
	// a poll failure. A local SQLite error from ReplaceCreditBudgets must not:
	// the feed was healthy and an outage marker would permit overdraft.
	if !validCreditBudgetSnapshot(snapshot) {
		w.recordPollFailure(ctx)
		return errors.New("invalid credit budget snapshot")
	}
	if err := w.store.ReplaceCreditBudgets(ctx, snapshot); err != nil {
		// The feed was healthy but the snapshot was dropped locally. Close
		// outage overdraft now: the old marker would otherwise keep
		// spending the expired cached balance.
		if clearErr := w.store.ClearCreditBudgetPollFailure(ctx); clearErr != nil {
			log.Printf("credit_billing.clear_poll_failure: %v", clearErr)
		}
		return err
	}
	w.nextExpiresAt = snapshot.ExpiresAt
	return nil
}

// validCreditBudgetSnapshot reports whether the Accounts budget payload is
// well formed. Every malformed field must record a poll failure before
// ReplaceCreditBudgets runs, because a local save error there is not an
// outage and must not open outage overdraft.
func validCreditBudgetSnapshot(snapshot relaystore.CreditBudgetSnapshot) bool {
	if snapshot.Revision < 0 || snapshot.GeneratedAt.IsZero() ||
		!snapshot.ExpiresAt.After(snapshot.GeneratedAt) || snapshot.OverdraftCredits < 0 {
		return false
	}
	for _, account := range snapshot.Accounts {
		if account.DID == "" || account.SettledUsageCredits < 0 {
			return false
		}
		for _, messageID := range account.SettledUsageIDs {
			if messageID == "" {
				return false
			}
		}
	}
	return true
}

// recordPollFailure marks the cached snapshot as coming from an outage.
// A canceled request is not a feed failure and must not open the overdraft.
func (w *CreditBillingWorker) recordPollFailure(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if err := w.store.RecordCreditBudgetPollFailure(ctx, time.Now().UTC()); err != nil {
		log.Printf("credit_billing.record_poll_failure: %v", err)
	}
}

func (w *CreditBillingWorker) settle(ctx context.Context) error {
	// Drain every pending batch, but reacquire the lock per batch so a
	// concurrent refresh only ever waits for one in-flight request.
	for {
		w.mu.Lock()
		n, err := w.settleOneBatchLocked(ctx)
		w.mu.Unlock()
		if err != nil || n == 0 {
			return err
		}
	}
}

// settleOneBatchLocked posts at most one <= 64-event batch and applies
// its settlement receipt. The caller must hold w.mu. Posting one batch
// at a time keeps the pinned batch intact: a lost reply returns
// immediately. The claimed batch stays marked settling in SQLite, so the
// next attempt (including after a restart) resends the exact same events
// instead of letting a newly inserted earlier-timestamp row displace
// one, and the next budget poll reconciles it through the snapshot's
// settled IDs.
func (w *CreditBillingWorker) settleOneBatchLocked(ctx context.Context) (int, error) {
	events, err := w.store.ClaimPendingCreditUsage(ctx, creditSettlementBatchSize)
	if err != nil || len(events) == 0 {
		return 0, err
	}
	body, err := json.Marshal(struct {
		Events []relaystore.CreditUsage `json:"events"`
	}{Events: events})
	if err != nil {
		return 0, err
	}
	var response struct {
		Revision int64                              `json:"revision"`
		Results  []relaystore.CreditUsageSettlement `json:"results"`
	}
	if err := w.request(ctx, http.MethodPost, "/internal/relay/billing/usage", body, &response); err != nil {
		return 0, err
	}
	if len(response.Results) != len(events) {
		return 0, errors.New("incomplete credit usage settlement")
	}
	counts := make(map[string]int64, len(events))
	for _, event := range events {
		counts[event.MessageID] = event.RecipientCount
	}
	for _, result := range response.Results {
		if result.Seq <= 0 || result.Seq > response.Revision || counts[result.MessageID] != result.ChargedCredits || result.ChargedCredits <= 0 {
			return 0, errors.New("invalid credit usage settlement")
		}
		delete(counts, result.MessageID)
	}
	if err := w.store.AcknowledgeCreditUsage(ctx, response.Results); err != nil {
		return 0, err
	}
	return len(events), nil
}

func (w *CreditBillingWorker) request(ctx context.Context, method, path string, body []byte, response any) error {
	req, err := http.NewRequestWithContext(ctx, method, w.origin+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("could not build billing request")
	}
	req.Header.Set("Authorization", "Bearer "+w.token)
	req.Header.Set("Cache-Control", "no-store")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("billing request failed: %w", errors.Unwrap(err))
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("billing endpoint returned HTTP %d", res.StatusCode)
	}
	const maxResponse = 16 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("read billing response: %w", err)
	}
	if len(data) > maxResponse || json.Unmarshal(data, response) != nil {
		return errors.New("invalid billing response")
	}
	return nil
}
