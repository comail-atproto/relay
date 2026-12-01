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
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// DefaultPLCURL is the default directory for did:plc resolution.
const DefaultPLCURL = "https://plc.directory"

// DefaultTimeout bounds detection and record reads, including DID resolution.
const DefaultTimeout = 1800 * time.Millisecond

// MaxResponseBytes limits DID-document and getRecord response parsing.
const MaxResponseBytes = 64 * 1024

// Client reads Marque records using the supplied HTTP client and timeout.
type Client struct {
	http    *http.Client
	plcURL  string
	timeout time.Duration
}

// NewClient reuses httpClient for directory and PDS requests. DIDs and
// service endpoints can choose attacker-controlled hosts, and this package
// does not block private-network dials itself, so the supplied client must
// carry that policy. A nil client defaults to the SSRF-guarded client so an
// omitted argument fails safe; callers that intentionally target an
// operator-configured private listener must pass that client explicitly.
// Empty plcURL and nonpositive timeout select the defaults.
func NewClient(httpClient *http.Client, plcURL string, timeout time.Duration) *Client {
	if plcURL == "" {
		plcURL = DefaultPLCURL
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if httpClient == nil {
		httpClient = ssrfguard.NewClient(timeout)
	}
	return &Client{http: httpClient, plcURL: plcURL, timeout: timeout}
}

// ResolvePDS reads a did:plc directory entry or a did:web document and
// returns its HTTPS #atproto_pds service origin. The caller appends XRPC paths.
func (c *Client) ResolvePDS(ctx context.Context, did string) (string, error) {
	did = strings.TrimSpace(did)
	if did == "" {
		return "", fmt.Errorf("marque: empty DID")
	}

	var url string
	switch {
	case strings.HasPrefix(did, "did:plc:"):
		url = strings.TrimRight(c.plcURL, "/") + "/" + neturl.PathEscape(did)
	case strings.HasPrefix(did, "did:web:"):
		host := strings.TrimPrefix(did, "did:web:")
		host = strings.ReplaceAll(host, ":", "/")
		url = "https://" + host + "/.well-known/did.json"
	default:
		return "", fmt.Errorf("marque: unsupported DID method: %q", did)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("marque: build PLC request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("marque: PLC lookup %s: %w", did, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("marque: PLC lookup %s: status %d", did, resp.StatusCode)
	}

	var doc struct {
		Service []struct {
			ID              string `json:"id"`
			Type            string `json:"type"`
			ServiceEndpoint string `json:"serviceEndpoint"`
		} `json:"service"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxResponseBytes)).Decode(&doc); err != nil {
		return "", fmt.Errorf("marque: decode PLC document for %s: %w", did, err)
	}
	for _, svc := range doc.Service {
		if (svc.ID == "#atproto_pds" || strings.HasSuffix(svc.ID, "#atproto_pds")) &&
			svc.Type == "AtprotoPersonalDataServer" && svc.ServiceEndpoint != "" {
			endpoint := strings.TrimRight(svc.ServiceEndpoint, "/")
			if err := validatePDSEndpoint(endpoint); err != nil {
				return "", fmt.Errorf("marque: PDS endpoint for %s: %w", did, err)
			}
			return endpoint, nil
		}
	}
	return "", fmt.Errorf("marque: no #atproto_pds service entry for %s", did)
}

// validatePDSEndpoint requires a bare HTTPS origin without credentials,
// query or fragment. Network-address restrictions belong to the supplied
// HTTP client so they also apply after DNS resolution and redirects.
func validatePDSEndpoint(raw string) error {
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
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("PDS URL must be an origin without credentials, path, query, or fragment")
	}
	return nil
}

// DetectResult carries the presence result and resolved PDS host for
// follow-up reads. Record is populated only when detection succeeds.
type DetectResult struct {
	Detected bool
	Record   *DomainRecord
	PDSHost  string
}

// DetectMarqueDomain reads at.marque.domain/<domain>, resolving the PDS
// when pdsHost is empty. Empty DID or domain returns an error. Failed
// lookups and invalid record identities are treated as absent so enrollment
// can use manual input; expected record absence is not logged.
func (c *Client) DetectMarqueDomain(ctx context.Context, did, pdsHost, domain string) (DetectResult, error) {
	did = strings.TrimSpace(did)
	domain = strings.TrimSpace(domain)
	pdsHost = strings.TrimRight(strings.TrimSpace(pdsHost), "/")
	if did == "" || domain == "" {
		return DetectResult{}, fmt.Errorf("marque: did and domain are required")
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	if pdsHost == "" {
		host, err := c.ResolvePDS(ctx, did)
		if err != nil {
			log.Printf("marque.detect.resolve_pds_failed: did=%s domain=%s err=%v", did, domain, err)
			return DetectResult{}, nil
		}
		pdsHost = host
	}

	env, ok, err := c.getRecordEnvelope(ctx, pdsHost, did, "at.marque.domain", domain)
	if err != nil || !ok || env.URI != "at://"+did+"/at.marque.domain/"+domain {
		return DetectResult{Detected: false, PDSHost: pdsHost}, nil
	}
	if _, err := syntax.ParseCID(env.CID); err != nil {
		return DetectResult{Detected: false, PDSHost: pdsHost}, nil
	}

	var domainRec DomainRecord
	if err := json.Unmarshal(env.Value, &domainRec); err != nil {
		log.Printf("marque.detect.parse_failed: did=%s domain=%s err=%v", did, domain, err)
		return DetectResult{Detected: false, PDSHost: pdsHost}, nil
	}
	// A matching rkey alone does not establish the record's type or domain.
	if domainRec.Type != "at.marque.domain" {
		return DetectResult{Detected: false, PDSHost: pdsHost}, nil
	}
	if !dnsRecordNamesDomain(domainRec.Domain, domain) {
		log.Printf("marque.detect.domain_mismatch: did=%s domain=%s record_domain=%q", did, domain, truncate([]byte(domainRec.Domain), 200))
		return DetectResult{Detected: false, PDSHost: pdsHost}, nil
	}
	return DetectResult{Detected: true, Record: &domainRec, PDSHost: pdsHost}, nil
}

// getRecordWithCID returns the raw value, CID and presence flag. Only
// 404 or a recognized record-not-found envelope returns false with no
// error. All other read failures return an error and must stop a write.
// Pass the CID as swapRecord to detect changes between a read and write.
func (c *Client) getRecordWithCID(ctx context.Context, pdsHost, did, collection, rkey string) (json.RawMessage, string, bool, error) {
	env, ok, err := c.getRecordEnvelope(ctx, pdsHost, did, collection, rkey)
	return env.Value, env.CID, ok, err
}

type recordEnvelope struct {
	URI   string          `json:"uri"`
	CID   string          `json:"cid"`
	Value json.RawMessage `json:"value"`
}

func (c *Client) getRecordEnvelope(ctx context.Context, pdsHost, did, collection, rkey string) (recordEnvelope, bool, error) {
	u := strings.TrimRight(pdsHost, "/") + "/xrpc/com.atproto.repo.getRecord?" + neturl.Values{
		"repo":       {did},
		"collection": {collection},
		"rkey":       {rkey},
	}.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		log.Printf("marque.get_record.build_req: did=%s collection=%s rkey=%s err=%v", did, collection, rkey, err)
		return recordEnvelope{}, false, fmt.Errorf("build getRecord request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		log.Printf("marque.get_record.http: did=%s collection=%s rkey=%s err=%v", did, collection, rkey, err)
		return recordEnvelope{}, false, fmt.Errorf("getRecord http: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		// Expected absence needs no log.
		return recordEnvelope{}, false, nil
	}
	if resp.StatusCode == http.StatusBadRequest {
		// Some PDS implementations report missing records through a 400 error
		// envelope. Other 400 responses remain read errors.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
		if isNotFoundEnvelope(body) {
			return recordEnvelope{}, false, nil
		}
		log.Printf("marque.get_record.http: did=%s collection=%s rkey=%s status=400 body=%q", did, collection, rkey, truncate(body, 200))
		return recordEnvelope{}, false, fmt.Errorf("getRecord 400 non-not-found: %s", truncate(body, 200))
	}
	if resp.StatusCode != http.StatusOK {
		log.Printf("marque.get_record.http: did=%s collection=%s rkey=%s status=%d", did, collection, rkey, resp.StatusCode)
		return recordEnvelope{}, false, fmt.Errorf("getRecord status %d", resp.StatusCode)
	}

	var env recordEnvelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxResponseBytes)).Decode(&env); err != nil {
		log.Printf("marque.get_record.decode: did=%s collection=%s rkey=%s err=%v", did, collection, rkey, err)
		return recordEnvelope{}, false, fmt.Errorf("decode getRecord envelope: %w", err)
	}
	return env, true, nil
}

// isNotFoundEnvelope recognizes RecordNotFound or an InvalidRequest
// message indicating absence. Other InvalidRequest errors are not absence.
func isNotFoundEnvelope(body []byte) bool {
	var env struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return false
	}
	if env.Error != "InvalidRequest" && env.Error != "RecordNotFound" {
		return false
	}
	m := strings.ToLower(env.Message)
	return strings.Contains(m, "not found") || strings.Contains(m, "could not locate") || env.Error == "RecordNotFound"
}

func truncate(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n]) + "…"
}
