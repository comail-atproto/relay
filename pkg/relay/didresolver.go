// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/domain"
)

var errDIDHandleNotFound = errors.New("DID document has no atproto handle")

// DIDDocument represents the relevant fields of an AT Protocol DID document.
type DIDDocument struct {
	ID                 string               `json:"id"`
	AlsoKnownAs        []string             `json:"alsoKnownAs"`
	VerificationMethod []VerificationMethod `json:"verificationMethod"`
}

// VerificationMethod is a single entry in a DID document's verificationMethod array.
type VerificationMethod struct {
	ID                 string `json:"id"`
	Type               string `json:"type"`
	PublicKeyMultibase string `json:"publicKeyMultibase"`
}

// DIDResolver fetches DID documents and extracts the atproto signing key.
type DIDResolver struct {
	client    *http.Client
	plcURL    string // default "https://plc.directory"
	lookupTXT func(ctx context.Context, name string) ([]string, error)
}

// NewDIDResolver creates a resolver with the given HTTP client.
func NewDIDResolver(client *http.Client, plcURL string) *DIDResolver {
	if plcURL == "" {
		plcURL = "https://plc.directory"
	}
	return &DIDResolver{
		client:    client,
		plcURL:    plcURL,
		lookupTXT: net.DefaultResolver.LookupTXT,
	}
}

// ResolveSigningKey fetches the DID document and returns the atproto signing key
// as a multibase-encoded string (e.g. "zQ3sh...").
func (r *DIDResolver) ResolveSigningKey(ctx context.Context, did string) (string, error) {
	doc, err := r.resolve(ctx, did)
	if err != nil {
		return "", err
	}

	// Look for the #atproto verification method
	target := did + "#atproto"
	for _, vm := range doc.VerificationMethod {
		if vm.ID == target && vm.Type == "Multikey" && vm.PublicKeyMultibase != "" {
			return vm.PublicKeyMultibase, nil
		}
	}

	return "", fmt.Errorf("no #atproto signing key found in DID document for %s", did)
}

func (r *DIDResolver) resolve(ctx context.Context, did string) (*DIDDocument, error) {
	var url string
	switch {
	case strings.HasPrefix(did, "did:plc:"):
		url = r.plcURL + "/" + did
	case strings.HasPrefix(did, "did:web:"):
		// did:web:example.com → https://example.com/.well-known/did.json
		host := strings.TrimPrefix(did, "did:web:")
		host = strings.ReplaceAll(host, ":", "/") // colons → path separators
		url = "https://" + host + "/.well-known/did.json"
	default:
		return nil, fmt.Errorf("unsupported DID method: %s", did)
	}

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch DID document: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DID resolution failed: HTTP %d for %s", resp.StatusCode, did)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("read DID document: %w", err)
	}

	var doc DIDDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse DID document: %w", err)
	}

	return &doc, nil
}

// ResolveHandleFromDID fetches the DID document and extracts the atproto
// handle from the alsoKnownAs field. Returns the bare handle (no "at://"
// prefix). Returns an error if no handle is found.
func (r *DIDResolver) ResolveHandleFromDID(ctx context.Context, did string) (string, error) {
	doc, err := r.resolve(ctx, did)
	if err != nil {
		return "", err
	}
	if doc.ID != did {
		return "", fmt.Errorf("%w: DID document ID does not match %s", domain.ErrProofAbsent, did)
	}
	for _, aka := range doc.AlsoKnownAs {
		if strings.HasPrefix(aka, "at://") {
			return strings.TrimPrefix(aka, "at://"), nil
		}
	}
	return "", fmt.Errorf("%w for %s", errDIDHandleNotFound, did)
}

// didRegex matches valid atproto DIDs — did:plc: or did:web:.
// Kept conservative so handle-shaped strings with unexpected prefixes
// don't get mistaken for DIDs.
var didRegex = regexp.MustCompile(`^did:(plc|web):[a-zA-Z0-9._%\-]+$`)

// LooksLikeDID returns true for strings that parse as an atproto DID.
// Caller uses this to route between IsHandle (resolve via DNS/HTTP) and
// direct DID handling.
func LooksLikeDID(s string) bool {
	return didRegex.MatchString(strings.TrimSpace(s))
}

// handleRegex is a permissive atproto handle check: one or more
// dot-separated labels, each [a-z0-9-] up to 63 chars, whole thing
// under ~253. Matches atproto spec § handle syntax.
var handleRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$`)

// LooksLikeHandle returns true for strings that parse as an atproto handle
// (not a DID). Used by UI code to decide whether to trigger resolution.
func LooksLikeHandle(s string) bool {
	s = strings.TrimPrefix(strings.TrimSpace(s), "@")
	return len(s) <= 253 && handleRegex.MatchString(s)
}

// ResolveHandle looks up a handle's DID. Races HTTPS well-known
// (https://{handle}/.well-known/atproto-did) against DNS TXT
// (_atproto.{handle}) — both are spec-compliant and either succeeding
// is sufficient. First valid DID wins; the loser is canceled.
//
// Sequential resolution shared a single deadline, so a hung HTTPS path
// (e.g. a redirect chain on the handle's root that traps requests to
// /.well-known/atproto-did) could starve DNS of its time budget. Racing
// gives DNS its own clock.
//
// Short-lived context recommended (5-10s) — the enrollment UI is blocked
// on this call.
func (r *DIDResolver) ResolveHandle(ctx context.Context, handle string) (string, error) {
	handle = strings.TrimPrefix(strings.TrimSpace(handle), "@")
	if !LooksLikeHandle(handle) {
		return "", fmt.Errorf("invalid handle syntax: %q", handle)
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		method string
		did    string
		err    error
	}
	results := make(chan result, 2)
	go func() {
		did, err := r.resolveHandleHTTPS(raceCtx, handle)
		results <- result{method: "https", did: did, err: err}
	}()
	go func() {
		did, err := r.resolveHandleDNS(raceCtx, handle)
		results <- result{method: "dns", did: did, err: err}
	}()

	var unavailable []error
	for i := 0; i < 2; i++ {
		res := <-results
		if res.err == nil {
			return res.did, nil
		}
		if !errors.Is(res.err, domain.ErrProofAbsent) {
			unavailable = append(unavailable, fmt.Errorf("%s: %w", res.method, res.err))
		}
	}
	if len(unavailable) > 0 {
		return "", fmt.Errorf("resolve handle %q: %w", handle, errors.Join(unavailable...))
	}
	return "", fmt.Errorf("%w: handle %q did not resolve via HTTPS or DNS", domain.ErrProofAbsent, handle)
}

func (r *DIDResolver) resolveHandleHTTPS(ctx context.Context, handle string) (string, error) {
	url := "https://" + handle + "/.well-known/atproto-did"
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return "", fmt.Errorf("%w: well-known returned %d", domain.ErrProofAbsent, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("well-known returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return "", err
	}
	did := strings.TrimSpace(string(body))
	if !LooksLikeDID(did) {
		return "", fmt.Errorf("%w: well-known body is not a DID", domain.ErrProofAbsent)
	}
	return did, nil
}

func (r *DIDResolver) resolveHandleDNS(ctx context.Context, handle string) (string, error) {
	lookup := r.lookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	records, err := lookup(ctx, "_atproto."+handle)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return "", fmt.Errorf("%w: %w", domain.ErrProofAbsent, err)
		}
		return "", err
	}
	var resolved string
	for _, rec := range records {
		if strings.HasPrefix(rec, "did=") {
			did := strings.TrimPrefix(rec, "did=")
			if !LooksLikeDID(did) || resolved != "" && resolved != did {
				return "", fmt.Errorf("%w: invalid or conflicting handle TXT records", domain.ErrProofAbsent)
			}
			resolved = did
		}
	}
	if resolved != "" {
		return resolved, nil
	}
	return "", fmt.Errorf("%w: no did= TXT record at _atproto.%s", domain.ErrProofAbsent, handle)
}

// HandleResolverAdapter adapts *DIDResolver into domain.HandleResolver.
// Domain verification checks the reverse binding only for a matching handle.
type HandleResolverAdapter struct {
	R *DIDResolver
}

// ResolveHandle implements domain.HandleResolver.
func (a HandleResolverAdapter) ResolveHandle(ctx context.Context, did string) (string, error) {
	if a.R == nil {
		return "", errors.New("DID resolver unavailable")
	}
	handle, err := a.R.ResolveHandleFromDID(ctx, did)
	if errors.Is(err, errDIDHandleNotFound) {
		return "", domain.ErrProofAbsent
	}
	if err != nil {
		return "", err
	}
	handle = strings.ToLower(strings.TrimSuffix(handle, "."))
	if !LooksLikeHandle(handle) {
		return "", fmt.Errorf("%w: invalid handle in DID document", domain.ErrProofAbsent)
	}
	return handle, nil
}

// VerifyHandle succeeds only when the handle resolves back to the same DID.
func (a HandleResolverAdapter) VerifyHandle(ctx context.Context, handle, did string) error {
	if a.R == nil {
		return errors.New("DID resolver unavailable")
	}
	resolved, err := a.R.ResolveHandle(ctx, handle)
	if err != nil {
		return err
	}
	if resolved != did {
		return fmt.Errorf("%w: handle resolves to a different DID", domain.ErrProofAbsent)
	}
	return nil
}
