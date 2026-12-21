// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Member-domain DKIM rotation endpoints.
//
// Owner surface (Builders session, domain-scoped):
//   GET  /admin/account/domain/{domain}/dkim-rotation
//   POST /admin/account/domain/{domain}/dkim-rotation/stage
//   POST /admin/account/domain/{domain}/dkim-rotation/activate
//   POST /admin/account/domain/{domain}/dkim-rotation/rollback
//   POST /admin/account/domain/{domain}/dkim-rotation/retire
//
// Operator surface (admin token):
//   GET  /admin/domain-dkim-rotation/{domain}
//   POST /admin/domain-dkim-rotation/{domain}/{stage|activate|rollback|retire}
//
// Activation requires both new DNS records to verify first.

const (
	sentinelDKIMRotationInProgress        = "dkim_rotation_in_progress"
	sentinelDKIMRotationNotStaged         = "dkim_rotation_not_staged"
	sentinelDKIMRotationStagedKeysChanged = "dkim_rotation_staged_keys_changed"
	sentinelDKIMRotationNotActive         = "dkim_rotation_not_active"
	sentinelDKIMRotationDNSPending        = "dkim_rotation_dns_pending"
	sentinelDKIMRotationOverlap           = "dkim_rotation_overlap_not_elapsed"
)

type dkimRotationRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

type dkimRotationResponse struct {
	Domain           string               `json:"domain"`
	State            string               `json:"state"`
	ActiveSelector   string               `json:"activeSelector"`
	PendingSelector  string               `json:"pendingSelector,omitempty"`
	PreviousSelector string               `json:"previousSelector,omitempty"`
	PendingRecords   []dkimRotationRecord `json:"pendingRecords,omitempty"`
	RSADNSVerified   bool                 `json:"rsaDnsVerified"`
	EdDNSVerified    bool                 `json:"edDnsVerified"`
	ActivatedAt      string               `json:"activatedAt,omitempty"`
	OverlapRetiresAt string               `json:"overlapRetiresAt,omitempty"`
	Error            string               `json:"error,omitempty"`
}

func (a *API) checkDKIMRotationDNS(ctx context.Context, domain string, keys *relay.DKIMKeys) *relay.DKIMDNSResult {
	check := a.consoleDomain.DKIMDNSCheck
	if check == nil {
		check = relay.CheckDKIMDNS
	}
	timeout := a.consoleDomain.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return check(ctx, domain, keys)
}

// newRotationSelector mints a fresh selector base that cannot collide
// with the selectors already in play for the domain.
func newRotationSelector(now time.Time, avoid ...string) (string, error) {
	for range 16 {
		var random [3]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", fmt.Errorf("mint DKIM rotation selector: %w", err)
		}
		selector := "atmos" + now.UTC().Format("20060102") + hex.EncodeToString(random[:])
		collides := false
		for _, candidate := range avoid {
			if candidate != "" && strings.EqualFold(candidate, selector) {
				collides = true
			}
		}
		if !collides {
			return selector, nil
		}
	}
	return "", fmt.Errorf("mint DKIM rotation selector: could not find a free selector")
}

func (a *API) buildDKIMRotationResponse(ctx context.Context, did, domain string) (dkimRotationResponse, error) {
	rot, err := a.store.GetDKIMRotation(ctx, did, domain)
	if err != nil {
		return dkimRotationResponse{}, err
	}
	if rot.State != relaystore.DKIMRotationStateStaged || len(rot.PendingRSA) == 0 || len(rot.PendingEd) == 0 {
		return dkimRotationResponseFor(domain, rot, nil, nil), nil
	}
	keys, err := relay.DKIMKeysFromStored(rot.PendingSelector, rot.PendingRSA, rot.PendingEd)
	if err != nil {
		return dkimRotationResponse{}, err
	}
	return dkimRotationResponseFor(domain, rot, keys, a.checkDKIMRotationDNS(ctx, domain, keys)), nil
}

func dkimRotationResponseFor(domain string, rot relaystore.DKIMRotation, keys *relay.DKIMKeys, result *relay.DKIMDNSResult) dkimRotationResponse {
	resp := dkimRotationResponse{
		Domain:           domain,
		State:            rot.State,
		ActiveSelector:   rot.ActiveSelector,
		PendingSelector:  rot.PendingSelector,
		PreviousSelector: rot.PreviousSelector,
	}
	if !rot.ActivatedAt.IsZero() {
		resp.ActivatedAt = rot.ActivatedAt.UTC().Format(time.RFC3339)
		resp.OverlapRetiresAt = rot.ActivatedAt.Add(relaystore.DKIMRotationOverlapWindow).UTC().Format(time.RFC3339)
	}
	if keys != nil {
		resp.PendingRecords = []dkimRotationRecord{
			{Name: keys.RSASelectorName() + "._domainkey." + domain, Type: "TXT", Value: keys.RSADNSRecord()},
			{Name: keys.EdSelectorName() + "._domainkey." + domain, Type: "TXT", Value: keys.EdDNSRecord()},
		}
	}
	if result != nil {
		resp.RSADNSVerified = result.RSAMatch
		resp.EdDNSVerified = result.EdMatch
	}
	return resp
}

func (a *API) writeDKIMRotationStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, relaystore.ErrDomainNotFound):
		writeError(w, http.StatusNotFound, sentinelMemberDomainNotFoundKey)
	case errors.Is(err, relaystore.ErrDKIMRotationInProgress):
		writeError(w, http.StatusConflict, sentinelDKIMRotationInProgress)
	case errors.Is(err, relaystore.ErrDKIMRotationNotStaged):
		writeError(w, http.StatusConflict, sentinelDKIMRotationNotStaged)
	case errors.Is(err, relaystore.ErrDKIMRotationKeysChanged):
		writeError(w, http.StatusConflict, sentinelDKIMRotationStagedKeysChanged)
	case errors.Is(err, relaystore.ErrDKIMRotationNotActive):
		writeError(w, http.StatusConflict, sentinelDKIMRotationNotActive)
	case errors.Is(err, relaystore.ErrDKIMRotationOverlapNotElapsed):
		writeError(w, http.StatusConflict, sentinelDKIMRotationOverlap)
	default:
		log.Printf("admin.dkim_rotation: store_error=%v", err)
		writeError(w, http.StatusInternalServerError, "store_error")
	}
}

// serveDKIMRotation runs one rotation action for an already-authorized
// owner DID. Callers resolve and check ownership before calling.
func (a *API) serveDKIMRotation(w http.ResponseWriter, r *http.Request, did, domain, action string) {
	ctx := r.Context()
	switch action {
	case "":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		resp, err := a.buildDKIMRotationResponse(ctx, did, domain)
		if err != nil {
			a.writeDKIMRotationStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	case "stage":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		current, err := a.store.GetDKIMRotation(ctx, did, domain)
		if err != nil {
			a.writeDKIMRotationStoreError(w, err)
			return
		}
		if current.State != "" {
			writeError(w, http.StatusConflict, sentinelDKIMRotationInProgress)
			return
		}
		selector, err := newRotationSelector(time.Now(),
			current.ActiveSelector, current.PendingSelector, current.PreviousSelector)
		if err != nil {
			log.Printf("admin.dkim_rotation: did=%s domain=%s selector_error=%v", loghash.ForLog(did), domain, err)
			writeError(w, http.StatusInternalServerError, "store_error")
			return
		}
		keys, err := relay.GenerateDKIMKeys(selector)
		if err != nil {
			log.Printf("admin.dkim_rotation: did=%s domain=%s generate_error=%v", loghash.ForLog(did), domain, err)
			writeError(w, http.StatusInternalServerError, "store_error")
			return
		}
		rsaBytes, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "store_error")
			return
		}
		edBytes, err := x509.MarshalPKCS8PrivateKey(keys.EdPriv)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "store_error")
			return
		}
		if err := a.store.StageDKIMRotation(ctx, did, domain, relaystore.DomainSigningKeys{
			Selector: selector, RSA: rsaBytes, Ed: edBytes,
		}); err != nil {
			a.writeDKIMRotationStoreError(w, err)
			return
		}
		resp, err := a.buildDKIMRotationResponse(ctx, did, domain)
		if err != nil {
			a.writeDKIMRotationStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	case "activate":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		current, err := a.store.GetDKIMRotation(ctx, did, domain)
		if err != nil {
			a.writeDKIMRotationStoreError(w, err)
			return
		}
		if current.State != relaystore.DKIMRotationStateStaged {
			writeError(w, http.StatusConflict, sentinelDKIMRotationNotStaged)
			return
		}
		pendingKeys, err := relay.DKIMKeysFromStored(current.PendingSelector, current.PendingRSA, current.PendingEd)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "store_error")
			return
		}
		result := a.checkDKIMRotationDNS(ctx, domain, pendingKeys)
		if result == nil || !result.Healthy() {
			resp := dkimRotationResponseFor(domain, current, pendingKeys, result)
			resp.Error = sentinelDKIMRotationDNSPending
			writeJSON(w, http.StatusConflict, resp)
			return
		}
		if err := a.store.ActivateDKIMRotation(ctx, did, domain, relaystore.DomainSigningKeys{
			Selector: current.PendingSelector, RSA: current.PendingRSA, Ed: current.PendingEd,
		}); err != nil {
			a.writeDKIMRotationStoreError(w, err)
			return
		}
		if invalidate := a.consoleDomain.InvalidateDKIMDNS; invalidate != nil {
			invalidate(domain)
		}
		resp, err := a.buildDKIMRotationResponse(ctx, did, domain)
		if err != nil {
			a.writeDKIMRotationStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	case "rollback", "retire":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var err error
		if action == "rollback" {
			err = a.store.RollbackDKIMRotation(ctx, did, domain)
		} else {
			err = a.store.RetirePreviousDKIMRotation(ctx, did, domain, time.Now().UTC())
		}
		if err != nil {
			a.writeDKIMRotationStoreError(w, err)
			return
		}
		if invalidate := a.consoleDomain.InvalidateDKIMDNS; action == "rollback" && invalidate != nil {
			invalidate(domain)
		}
		resp, err := a.buildDKIMRotationResponse(ctx, did, domain)
		if err != nil {
			a.writeDKIMRotationStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	default:
		http.NotFound(w, r)
	}
}

// serveOwnerDKIMRotation is the Builders-session surface. The route
// allowlist already bound the session DID to this domain; recheck so
// direct (non-proxied) calls stay safe.
func (a *API) serveOwnerDKIMRotation(w http.ResponseWriter, r *http.Request, domain, action string) {
	verified, ok := buildersAccountSession(r)
	if !ok {
		http.Error(w, "account proof required", http.StatusUnauthorized)
		return
	}
	md, err := a.store.GetMemberDomain(r.Context(), domain)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error")
		return
	}
	if md == nil || md.DID != verified.DID {
		writeError(w, http.StatusNotFound, sentinelMemberDomainNotFoundKey)
		return
	}
	a.serveDKIMRotation(w, r, verified.DID, domain, action)
}

// handleOperatorDKIMRotation is the admin-token surface:
// /admin/domain-dkim-rotation/{domain}[/{action}]. The operator
// resolves the owning DID from the stored domain row.
func (a *API) handleOperatorDKIMRotation(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/admin/domain-dkim-rotation/")
	domain, action, _ := strings.Cut(rest, "/")
	if domain == "" {
		http.Error(w, "domain required", http.StatusBadRequest)
		return
	}
	md, err := a.store.GetMemberDomain(r.Context(), domain)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error")
		return
	}
	if md == nil {
		writeError(w, http.StatusNotFound, sentinelMemberDomainNotFoundKey)
		return
	}
	a.serveDKIMRotation(w, r, md.DID, domain, action)
}
