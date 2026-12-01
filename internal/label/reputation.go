// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/comail-atproto/comail-relay/internal/trustsignal"
)

// SenderReputation mirrors the relay's relaystore.SenderReputation JSON shape.
type SenderReputation struct {
	Sentinel     *trustsignal.Signal `json:"sentinel,omitempty"`
	DID          string              `json:"did"`
	Since        time.Time           `json:"since"`
	Until        time.Time           `json:"until"`
	Total        int64               `json:"total"`
	Bounces      int64               `json:"bounces"`
	Complaints   int64               `json:"complaints"`
	SuspendedNow bool                `json:"suspendedNow"`
}

// ReputationQuerier fetches sender reputation data for a DID over a time window.
type ReputationQuerier interface {
	SenderReputation(ctx context.Context, did string, since time.Time) (*SenderReputation, error)
}

// HTTPReputationClient queries the relay's /admin/sender-reputation endpoint.
type HTTPReputationClient struct {
	baseURL   string
	authToken string
	client    *http.Client
}

// NewHTTPReputationClient creates a client that talks to the relay's admin
// API. The caller must supply the HTTP client and its network policy
// explicitly: ssrfguard.NewClient for public destinations, or a plain
// client for operator-configured private listeners (for example the
// private admin address, whose CGNAT range the guard blocks by design).
// A nil client panics so an omitted policy fails closed at startup.
func NewHTTPReputationClient(baseURL, authToken string, client *http.Client) *HTTPReputationClient {
	if client == nil {
		panic("label: NewHTTPReputationClient httpClient is required (pass ssrfguard.NewClient or an explicit client)")
	}
	return &HTTPReputationClient{
		baseURL:   baseURL,
		authToken: authToken,
		client:    client,
	}
}

const (
	cleanSenderMinSamples       = 50
	cleanSenderMaxBounceRate    = 0.05  // 5%
	cleanSenderMaxComplaintRate = 0.001 // 0.1%
)

// computeCleanSender evaluates whether a sender qualifies for the
// clean-sender label based on their reputation data. Returns false on
// error or unavailable Sentinel evidence. Reconciliation withdraws an existing
// endorsement but preserves independently verified authorization labels.
func computeCleanSender(rep *SenderReputation, err error) bool {
	if err != nil || rep == nil {
		return false
	}
	if rep.Sentinel.Effect(time.Now()) != "positive" || rep.SuspendedNow {
		return false
	}
	if rep.Total < cleanSenderMinSamples {
		return false
	}
	bounceRate := float64(rep.Bounces) / float64(rep.Total)
	if bounceRate >= cleanSenderMaxBounceRate {
		return false
	}
	complaintRate := float64(rep.Complaints) / float64(rep.Total)
	return complaintRate < cleanSenderMaxComplaintRate
}

func (c *HTTPReputationClient) SenderReputation(ctx context.Context, did string, since time.Time) (*SenderReputation, error) {
	u := c.baseURL + "/admin/sender-reputation?did=" + url.QueryEscape(did) + "&since=" + url.QueryEscape(since.UTC().Format(time.RFC3339))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.authToken)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reputation request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("reputation request: status %d: %s", resp.StatusCode, body)
	}

	var rep SenderReputation
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rep); err != nil {
		return nil, fmt.Errorf("decode reputation: %w", err)
	}
	return &rep, nil
}
