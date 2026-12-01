// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	neturl "net/url"
	"strings"
)

// ListUserDomainsMaxResponseBytes bounds listRecords response parsing.
const ListUserDomainsMaxResponseBytes = 256 * 1024

// ListUserDomains reads one page of at.marque.domain records in PDS order.
// It resolves the PDS when pdsHost is empty and does not follow the cursor
// or set a page size. Empty DID, resolution failure or a malformed response
// envelope returns an error. Request failures and non-200 statuses return
// an empty result; malformed individual records are logged and skipped.
// Callers can fall back to manual input on an empty result or error.
func (c *Client) ListUserDomains(ctx context.Context, did, pdsHost string) ([]DomainRecord, error) {
	did = strings.TrimSpace(did)
	pdsHost = strings.TrimRight(strings.TrimSpace(pdsHost), "/")
	if did == "" {
		return nil, fmt.Errorf("marque: empty DID")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	if pdsHost == "" {
		host, err := c.ResolvePDS(ctx, did)
		if err != nil {
			log.Printf("marque.list_user_domains.resolve_pds_failed: did=%s err=%v", did, err)
			return nil, fmt.Errorf("marque: resolve pds: %w", err)
		}
		pdsHost = host
	}

	u := pdsHost + "/xrpc/com.atproto.repo.listRecords?" + neturl.Values{
		"repo":       {did},
		"collection": {"at.marque.domain"},
	}.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		log.Printf("marque.list_user_domains.build_req: did=%s err=%v", did, err)
		return nil, nil
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		log.Printf("marque.list_user_domains.http: did=%s err=%v", did, err)
		return nil, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode >= 500 {
		log.Printf("marque.list_user_domains.http: did=%s status=%d (treating as empty)", did, resp.StatusCode)
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		log.Printf("marque.list_user_domains.http: did=%s status=%d (treating as empty)", did, resp.StatusCode)
		return nil, nil
	}

	var env struct {
		Records []struct {
			URI   string          `json:"uri"`
			CID   string          `json:"cid"`
			Value json.RawMessage `json:"value"`
		} `json:"records"`
		Cursor string `json:"cursor"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, ListUserDomainsMaxResponseBytes)).Decode(&env); err != nil {
		// Surface envelope errors so the caller can log before falling back.
		return nil, fmt.Errorf("marque: decode listRecords response: %w", err)
	}

	out := make([]DomainRecord, 0, len(env.Records))
	for _, r := range env.Records {
		if len(r.Value) == 0 {
			continue
		}
		var rec DomainRecord
		if err := json.Unmarshal(r.Value, &rec); err != nil {
			log.Printf("marque.list_user_domains.parse_record: did=%s uri=%s err=%v", did, r.URI, err)
			continue
		}
		if strings.TrimSpace(rec.Domain) == "" {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}
