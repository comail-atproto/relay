// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// PutRecorder writes through an authenticated session to its PDS. The
// caller binds that session to the DID and PDS used for the preceding read.
// Implement SwapPutRecorder to protect updates with the read record's CID.
type PutRecorder interface {
	PutRecord(ctx context.Context, collection, rkey string, record any) error
}

// SwapPutRecorder supports conditional writes using the read record's CID.
// A changed record must surface an InvalidSwap error for the caller to retry.
type SwapPutRecorder interface {
	PutRecorder
	PutRecordWithSwap(ctx context.Context, collection, rkey string, record any, swapCID string) error
}

// ErrSwapMismatch means a conditional write found that the record changed.
// Retry MergeAndWriteDNS to read and merge the latest record.
var ErrSwapMismatch = fmt.Errorf("marque: at.marque.dns record was modified between read and write")

// MergeWriter reads with Client and writes through PutRecorder. Callers
// must bind the writer to the same DID and PDS; production adapters create
// a writer per authenticated session. Conditional updates require swap
// support and a nonempty CID. Otherwise the write is unconditional and
// can overwrite concurrent changes, including during initial creation.
type MergeWriter struct {
	Client      *Client
	PutRecorder PutRecorder
	Now         func() time.Time // injectable for tests; nil → time.Now
}

// MergeAndWriteDNS reads at.marque.dns/<domain>, merges additions and
// writes the result. Reads are public; writes use PutRecorder's session.
// The caller must bind did and pdsHost to that session because this method
// does not verify the binding. Read and merge errors stop publication.
// Existing creation timestamps survive; new records use Now or time.Now.
// Conditional-write conflicts return ErrSwapMismatch without an automatic
// retry. Without both a CID and swap support, writes have no conflict check.
func (w *MergeWriter) MergeAndWriteDNS(ctx context.Context, did, pdsHost, domain string, additions []DNSRecord) error {
	if w.Client == nil {
		return fmt.Errorf("marque: MergeWriter.Client is nil")
	}
	if w.PutRecorder == nil {
		return fmt.Errorf("marque: MergeWriter.PutRecorder is nil")
	}
	did = strings.TrimSpace(did)
	domain = strings.TrimSpace(domain)
	pdsHost = strings.TrimRight(strings.TrimSpace(pdsHost), "/")
	if did == "" || domain == "" || pdsHost == "" {
		return fmt.Errorf("marque: did, pdsHost, and domain are required")
	}
	if len(additions) == 0 {
		return fmt.Errorf("marque: no additions supplied")
	}

	existing, cid, found, err := w.Client.ListDNSRecords(ctx, did, pdsHost, domain)
	if err != nil {
		return fmt.Errorf("marque: read existing record: %w", err)
	}

	now := time.Now
	if w.Now != nil {
		now = w.Now
	}

	var merged []DNSRecord
	if found && existing != nil {
		merged, err = MergeRecords(existing.Records, additions)
	} else {
		merged, err = MergeRecords(nil, additions)
	}

	if err != nil {
		return err
	}

	record := DNSRecordSet{
		Type:    "at.marque.dns",
		Domain:  domain,
		Records: merged,
	}
	if found && existing != nil && existing.CreatedAt != "" {
		record.CreatedAt = existing.CreatedAt
	} else {
		record.CreatedAt = now().UTC().Format(time.RFC3339)
	}

	if swap, ok := w.PutRecorder.(SwapPutRecorder); ok && cid != "" {
		err := swap.PutRecordWithSwap(ctx, "at.marque.dns", domain, record, cid)
		if err == nil {
			log.Printf("marque.write: did=%s domain=%s merged=%d swap_cid=%s", did, domain, len(merged), cid)
			return nil
		}
		if isInvalidSwapError(err) {
			return ErrSwapMismatch
		}
		return fmt.Errorf("marque: putRecord with swap: %w", err)
	}

	// Missing swap support or CID leaves a race between this read and write.
	// This also applies to initial creation; keep the fallback observable.
	if cid == "" && found {
		log.Printf("marque.write.no_cid: did=%s domain=%s — read succeeded but no cid captured; race window applies", did, domain)
	} else if !found {
		log.Printf("marque.write.create: did=%s domain=%s — no existing record; creating fresh at.marque.dns", did, domain)
	} else {
		log.Printf("marque.write.no_swap_support: did=%s domain=%s — PutRecorder does not implement SwapPutRecorder; race window applies", did, domain)
	}
	if err := w.PutRecorder.PutRecord(ctx, "at.marque.dns", domain, record); err != nil {
		return fmt.Errorf("marque: putRecord: %w", err)
	}
	log.Printf("marque.write: did=%s domain=%s merged=%d swap=none", did, domain, len(merged))
	return nil
}

// isInvalidSwapError recognizes wrapped PDS errors by the InvalidSwap
// marker; recorder implementations may use different concrete error types.
func isInvalidSwapError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "InvalidSwap")
}

// HTTPPutRecorder posts records with an optional bearer token. Production
// OAuth callers use the session adapter; this helper does not enforce
// session binding or network policy beyond its supplied HTTP client.
type HTTPPutRecorder struct {
	HTTP        *http.Client
	PDSHost     string
	Repo        string // user's DID
	BearerToken string // empty omits the Authorization header
}

// PutRecord writes without a swapRecord condition.
func (p *HTTPPutRecorder) PutRecord(ctx context.Context, collection, rkey string, record any) error {
	return p.put(ctx, collection, rkey, record, "")
}

// PutRecordWithSwap sends a nonempty swapCID as the swapRecord condition.
func (p *HTTPPutRecorder) PutRecordWithSwap(ctx context.Context, collection, rkey string, record any, swapCID string) error {
	return p.put(ctx, collection, rkey, record, swapCID)
}

func (p *HTTPPutRecorder) put(ctx context.Context, collection, rkey string, record any, swapCID string) error {
	if p.HTTP == nil {
		return fmt.Errorf("marque: HTTPPutRecorder.HTTP is nil")
	}
	if p.PDSHost == "" || p.Repo == "" {
		return fmt.Errorf("marque: HTTPPutRecorder.PDSHost and Repo are required")
	}
	body := map[string]any{
		"repo":       p.Repo,
		"collection": collection,
		"rkey":       rkey,
		"record":     record,
	}
	if swapCID != "" {
		body["swapRecord"] = swapCID
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marque: marshal putRecord body: %w", err)
	}
	u := strings.TrimRight(p.PDSHost, "/") + "/xrpc/com.atproto.repo.putRecord"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(string(buf)))
	if err != nil {
		return fmt.Errorf("marque: build putRecord request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if p.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+p.BearerToken)
	}
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("marque: putRecord http: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxResponseBytes))
		return nil
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	var env struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(respBody, &env)
	if env.Error == "InvalidSwap" {
		return fmt.Errorf("marque: InvalidSwap: %s", env.Message)
	}
	return fmt.Errorf("marque: putRecord http %d: %s", resp.StatusCode, truncate(respBody, 200))
}

var _ PutRecorder = (*HTTPPutRecorder)(nil)
var _ SwapPutRecorder = (*HTTPPutRecorder)(nil)
