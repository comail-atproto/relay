// SPDX-License-Identifier: AGPL-3.0-or-later

package serviceauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
)

// DIDDocument holds the fields of an atproto DID document relevant for
// service-auth verification.
type DIDDocument struct {
	ID                 string               `json:"id"`
	VerificationMethod []VerificationMethod `json:"verificationMethod"`
}

// VerificationMethod is one entry in a DID document's verificationMethod array.
type VerificationMethod struct {
	ID                 string `json:"id"`
	Type               string `json:"type"`
	PublicKeyMultibase string `json:"publicKeyMultibase"`
}

// DIDResolver resolves a DID string to its DID document.
// Tests inject a fixture implementation so no real network calls are made.
type DIDResolver interface {
	ResolveDIDDocument(ctx context.Context, did string) (*DIDDocument, error)
}

// didCacheEntry holds a cached DID document and its expiry time.
type didCacheEntry struct {
	doc       *DIDDocument
	expiresAt time.Time
}

// HTTPDIDResolver resolves DID documents over HTTP with an in-memory TTL cache.
//
// did:plc → GET {plcURL}/{did}
// did:web → GET https://{host}/.well-known/did.json  (percent-decoding %3A port form)
type HTTPDIDResolver struct {
	client *http.Client
	plcURL string

	mu    sync.Mutex
	cache map[string]didCacheEntry
	ttl   time.Duration
}

// NewHTTPDIDResolver creates a resolver with the given HTTP client.
// plcURL defaults to "https://plc.directory" when empty.
// The DID document cache TTL is 5 minutes.
func NewHTTPDIDResolver(client *http.Client, plcURL string) *HTTPDIDResolver {
	if plcURL == "" {
		plcURL = "https://plc.directory"
	}
	return &HTTPDIDResolver{
		client: client,
		plcURL: plcURL,
		cache:  make(map[string]didCacheEntry),
		ttl:    5 * time.Minute,
	}
}

// ResolveDIDDocument fetches and returns the DID document for did.
// Results are cached for 5 minutes.
func (r *HTTPDIDResolver) ResolveDIDDocument(ctx context.Context, did string) (*DIDDocument, error) {
	if !didpkg.Valid(did) {
		return nil, fmt.Errorf("serviceauth: invalid DID syntax: %q", did)
	}

	r.mu.Lock()
	if e, ok := r.cache[did]; ok && time.Now().Before(e.expiresAt) {
		r.mu.Unlock()
		return e.doc, nil
	}
	r.mu.Unlock()

	rawURL, err := r.buildURL(did)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("serviceauth: build DID request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("serviceauth: fetch DID document %s: %w", did, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("serviceauth: DID resolution HTTP %d for %s", resp.StatusCode, did)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("serviceauth: read DID document: %w", err)
	}

	var doc DIDDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("serviceauth: parse DID document: %w", err)
	}

	r.mu.Lock()
	r.cache[did] = didCacheEntry{doc: &doc, expiresAt: time.Now().Add(r.ttl)}
	r.mu.Unlock()

	return &doc, nil
}

// buildURL constructs the fetch URL for a DID.
//
// did:web encoding rules (https://w3c-ccg.github.io/did-method-web/):
//   - did:web:example.com → https://example.com/.well-known/did.json
//   - did:web:example.com%3A8443 → https://example.com:8443/.well-known/did.json
//     (%3A is a percent-encoded colon used for the port separator in the host)
//   - did:web:example.com:path:to → https://example.com/path/to/did.json
//     (literal unencoded colons in the did:web suffix are path separators)
func (r *HTTPDIDResolver) buildURL(did string) (string, error) {
	switch {
	case strings.HasPrefix(did, "did:plc:"):
		return r.plcURL + "/" + did, nil
	case strings.HasPrefix(did, "did:web:"):
		suffix := strings.TrimPrefix(did, "did:web:")
		// Split on literal ":" (path separators in did:web spec) first, then
		// percent-decode each segment individually.  This preserves %3A inside
		// the first (host) segment as the port separator after decoding.
		segments := strings.Split(suffix, ":")
		for i, seg := range segments {
			decoded, err := url.PathUnescape(seg)
			if err != nil {
				return "", fmt.Errorf("serviceauth: invalid did:web segment %q: %w", seg, err)
			}
			segments[i] = decoded
		}
		if len(segments) == 1 {
			return "https://" + segments[0] + "/.well-known/did.json", nil
		}
		return "https://" + segments[0] + "/" + strings.Join(segments[1:], "/") + "/did.json", nil
	default:
		return "", fmt.Errorf("serviceauth: unsupported DID method in %q", did)
	}
}
