// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type pdsTarget struct {
	ProviderID                     string `json:"providerId"`
	Origin                         string `json:"origin"`
	SpaceURI                       string `json:"spaceUri"`
	RepoDID                        string `json:"repoDid"`
	Epoch                          string `json:"epoch"`
	AuthorityCertificateSHA256     string `json:"authorityCertificateSha256,omitempty"`
	AuthorityCertificateGeneration string `json:"authorityCertificateGeneration,omitempty"`
}

func pdsTargetDigest(target pdsTarget) string {
	data, _ := json.Marshal(target)
	sum := sha256.Sum256(append([]byte("comail-pds-target-v1\x00"), data...))
	return "sha256-" + hex.EncodeToString(sum[:])
}

type pdsHost struct {
	base, token string
	client      *http.Client
}

func newPDSHost(base, token string, client *http.Client) (*pdsHost, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(base, "#") || token == "" {
		return nil, errors.New("invalid PDS submission host configuration")
	}
	if !slices.Contains([]string{"", "/", "/authority", "/authority/"}, u.EscapedPath()) {
		return nil, errors.New("invalid PDS submission host path")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &pdsHost{base: strings.TrimSuffix(base, "/"), token: token, client: &c}, nil
}

func (h *pdsHost) call(ctx context.Context, path string, input, output any, limit int64) error {
	payload, err := json.Marshal(input)
	if err != nil {
		return err
	}
	defer clear(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.base+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set("Content-Type", "application/json")
	switch request := input.(type) {
	case pdsClaimRequest:
		mode := "1"
		if request.readAfterPreparation {
			mode = "revalidate"
		}
		req.Header.Set("X-Comail-Claim-Message", mode)
	case pdsMessageRequest:
		if request.snapshotID != "" {
			req.Header.Set("X-Comail-Claim-Snapshot", request.snapshotID)
		}
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("PDS submission host rejected request")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	defer clear(body)
	if err != nil || int64(len(body)) > limit {
		return errors.New("invalid PDS submission host response")
	}
	if err := json.Unmarshal(body, output); err != nil {
		return errors.New("invalid PDS submission host response")
	}
	return nil
}

func (h *pdsHost) resolve(ctx context.Context, actor string) (pdsTarget, error) {
	var response struct {
		Version   int       `json:"version"`
		Target    pdsTarget `json:"target"`
		Supported bool      `json:"supported"`
	}
	request := struct {
		Version  int    `json:"version"`
		ActorDID string `json:"actorDid"`
	}{3, actor}
	if err := h.call(ctx, "/v3/submissions/resolve", request, &response, 65536); err != nil {
		return pdsTarget{}, err
	}
	if response.Version != 3 || !response.Supported || response.Target.RepoDID != actor || response.Target.ProviderID == "" || response.Target.Origin == "" || response.Target.SpaceURI == "" || response.Target.Epoch == "" {
		return pdsTarget{}, errors.New("PDS submission target mismatch")
	}
	return response.Target, nil
}

type pdsIntent struct {
	OperationID      string   `json:"operationId"`
	LogicalMessageID string   `json:"logicalMessageId"`
	Fingerprint      string   `json:"fingerprint"`
	Sender           string   `json:"sender"`
	Recipients       []string `json:"recipients"`
	NotBefore        string   `json:"notBefore,omitempty"`
	DSNNotify        []string `json:"dsnNotify,omitempty"`
}

// An accepted pdsOutcome has an SMTP 2xx code, or the digest of a verified
// Inbox receipt when the message skipped SMTP.
type pdsOutcome struct {
	Recipient string `json:"recipient"`
	Status    string `json:"status"`
	SMTPCode  int    `json:"smtpCode,omitempty"`
	Receipt   string `json:"receipt,omitempty"`
}
type pdsDecision struct {
	Attempt          uint32       `json:"attempt"`
	Decision         string       `json:"decision"`
	ClaimTokenSHA256 string       `json:"claimTokenSha256,omitempty"`
	ClaimedAt        string       `json:"claimedAt,omitempty"`
	CompletedAt      string       `json:"completedAt,omitempty"`
	Recipients       []string     `json:"recipients"`
	Result           []pdsOutcome `json:"result,omitempty"`
}
type pdsState struct {
	SubmissionID  string        `json:"submissionId"`
	OperationID   string        `json:"operationId"`
	RequestDigest string        `json:"requestDigest"`
	Intent        pdsIntent     `json:"intent"`
	Decisions     []pdsDecision `json:"decisions"`
	Status        string        `json:"status"`
	Attempt       uint32        `json:"attempt"`
	message       json.RawMessage
}
type pdsClaim struct {
	readAfterPreparation bool
	TargetDigest         string   `json:"-"`
	OperationID          string   `json:"operationId"`
	RequestDigest        string   `json:"requestDigest"`
	Attempt              uint32   `json:"attempt"`
	ClaimToken           string   `json:"claimToken"`
	Recipients           []string `json:"recipients"`
}

type pdsClaimRequest struct {
	Version int       `json:"version"`
	Target  pdsTarget `json:"target"`
	pdsClaim
}

func (h *pdsHost) claim(ctx context.Context, target pdsTarget, claim pdsClaim) (pdsState, error) {
	request := pdsClaimRequest{3, target, claim}
	var response struct {
		Version    int             `json:"version"`
		ProviderID string          `json:"providerId"`
		Target     pdsTarget       `json:"target"`
		Result     json.RawMessage `json:"result"`
		ClaimToken string          `json:"claimToken"`
		Message    json.RawMessage `json:"message"`
	}
	defer func() { clear(response.Message) }()
	if err := h.call(ctx, "/v3/submissions/claim", request, &response, 15<<20); err != nil {
		return pdsState{}, err
	}
	var state pdsState
	if len(response.Result) > 1<<20 || json.Unmarshal(response.Result, &state) != nil {
		return pdsState{}, errors.New("invalid PDS submission claim")
	}
	if response.Version != 3 || response.ProviderID != target.ProviderID || response.Target != target || response.ClaimToken != claim.ClaimToken || state.OperationID != claim.OperationID || state.Intent.OperationID != claim.OperationID || state.RequestDigest != claim.RequestDigest || state.Attempt != claim.Attempt || state.SubmissionID == "" {
		return pdsState{}, errors.New("PDS submission claim mismatch")
	}
	sum := sha256.Sum256([]byte(claim.ClaimToken))
	if len(state.Decisions) == 0 {
		return pdsState{}, errors.New("PDS submission decision missing")
	}
	decision := state.Decisions[len(state.Decisions)-1]
	if decision.Attempt != claim.Attempt || decision.Decision != "send" || decision.ClaimTokenSHA256 != "sha256-"+hex.EncodeToString(sum[:]) || !validPDSHostTime(decision.ClaimedAt) || decision.CompletedAt != "" || !slices.Equal(decision.Recipients, claim.Recipients) || len(decision.Result) != 0 {
		return pdsState{}, errors.New("PDS submission decision mismatch")
	}
	if !bytes.Equal(response.Message, []byte("null")) {
		state.message, response.Message = response.Message, nil
	}
	return state, nil
}

type pdsMessageRequest struct {
	snapshotID    string
	Version       int       `json:"version"`
	Target        pdsTarget `json:"target"`
	OperationID   string    `json:"operationId"`
	RequestDigest string    `json:"requestDigest"`
	Attempt       uint32    `json:"attempt"`
	ClaimToken    string    `json:"claimToken"`
}

type pdsMessageResponse struct {
	SnapshotID       string    `json:"snapshotId,omitempty"`
	Version          int       `json:"version"`
	ProviderID       string    `json:"providerId"`
	Target           pdsTarget `json:"target"`
	SubmissionID     string    `json:"submissionId"`
	OperationID      string    `json:"operationId"`
	Attempt          uint32    `json:"attempt"`
	LogicalMessageID string    `json:"logicalMessageId"`
	Fingerprint      string    `json:"fingerprint"`
	Raw              []byte    `json:"raw"`
}

func (response pdsMessageResponse) matches(target pdsTarget, claim pdsClaim, state pdsState) bool {
	return response.Version == 3 && response.ProviderID == target.ProviderID && response.Target == target &&
		response.SubmissionID == state.SubmissionID && response.OperationID == claim.OperationID && response.Attempt == claim.Attempt &&
		response.LogicalMessageID == state.Intent.LogicalMessageID && response.Fingerprint == state.Intent.Fingerprint
}

func (h *pdsHost) message(ctx context.Context, target pdsTarget, claim pdsClaim, state pdsState) ([]byte, error) {
	var cached pdsMessageResponse
	if state.message != nil {
		if len(state.message) > 14<<20 || json.Unmarshal(state.message, &cached) != nil || !cached.matches(target, claim, state) || len(cached.Raw) == 0 || len(cached.Raw) > 10<<20 {
			clear(cached.Raw)
			return nil, errors.New("invalid PDS submission message")
		}
		if !claim.readAfterPreparation {
			return cached.Raw, nil
		}
	}

	// Accounting can outlast a move or deletion. Only the host can confirm
	// that the claim and the message are still current in Sent.
	request := pdsMessageRequest{
		Version: 3, Target: target, OperationID: claim.OperationID,
		RequestDigest: claim.RequestDigest, Attempt: claim.Attempt, ClaimToken: claim.ClaimToken,
	}
	if localDeliveryDigest.MatchString(cached.SnapshotID) {
		request.snapshotID = cached.SnapshotID
	}
	var response pdsMessageResponse
	err := h.call(ctx, "/v3/submissions/message", request, &response, 14<<20)
	if err == nil && !response.matches(target, claim, state) {
		err = errors.New("PDS submission message mismatch")
	}
	if err == nil && request.snapshotID != "" && response.SnapshotID == request.snapshotID && response.Raw == nil {
		return cached.Raw, nil
	}
	clear(cached.Raw)
	if err != nil {
		clear(response.Raw)
		return nil, err
	}
	if response.SnapshotID != "" || len(response.Raw) == 0 || len(response.Raw) > 10<<20 {
		clear(response.Raw)
		return nil, errors.New("PDS submission message mismatch")
	}
	return response.Raw, nil
}

func (h *pdsHost) recordResult(ctx context.Context, target pdsTarget, claim pdsClaim, outcomes []pdsOutcome) error {
	request := struct {
		Version       int          `json:"version"`
		Target        pdsTarget    `json:"target"`
		OperationID   string       `json:"operationId"`
		RequestDigest string       `json:"requestDigest"`
		Attempt       uint32       `json:"attempt"`
		ClaimToken    string       `json:"claimToken"`
		Outcomes      []pdsOutcome `json:"outcomes"`
	}{3, target, claim.OperationID, claim.RequestDigest, claim.Attempt, claim.ClaimToken, outcomes}
	var response struct {
		Version    int       `json:"version"`
		ProviderID string    `json:"providerId"`
		Target     pdsTarget `json:"target"`
		Result     pdsState  `json:"result"`
	}
	if err := h.call(ctx, "/v3/submissions/result", request, &response, 1<<20); err != nil {
		return err
	}
	state := response.Result
	if response.Version != 3 || response.ProviderID != target.ProviderID || response.Target != target || state.SubmissionID == "" || state.OperationID != claim.OperationID || state.Intent.OperationID != claim.OperationID || state.RequestDigest != claim.RequestDigest || state.Attempt != claim.Attempt || len(state.Decisions) == 0 {
		return errors.New("PDS submission result mismatch")
	}
	decision := state.Decisions[len(state.Decisions)-1]
	sum := sha256.Sum256([]byte(claim.ClaimToken))
	if decision.Attempt != claim.Attempt || decision.Decision != "send" || decision.ClaimTokenSHA256 != "sha256-"+hex.EncodeToString(sum[:]) || !validPDSHostTime(decision.ClaimedAt) || !validPDSHostTime(decision.CompletedAt) || decision.CompletedAt < decision.ClaimedAt || !slices.Equal(decision.Recipients, claim.Recipients) || !slices.Equal(decision.Result, outcomes) {
		return errors.New("PDS submission result mismatch")
	}
	return nil
}

func validPDSHostTime(value string) bool {
	parsed, err := time.Parse(time.RFC3339, value)
	return err == nil && parsed.UTC().Format(time.RFC3339) == value
}
