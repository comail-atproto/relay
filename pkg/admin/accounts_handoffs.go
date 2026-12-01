// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/gdpr"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func (a *API) provisionAccountDomain(w http.ResponseWriter, r *http.Request) {
	a.provisionDomain(w, r, a.store.ProvisionDomain, nil)
}

func (a *API) provisionDomain(w http.ResponseWriter, r *http.Request, provision func(context.Context, string, string, string, func() (relaystore.DomainSigningKeys, error)) (relaystore.DomainSigningKeys, error), authorize func(context.Context, string, string, string) error) {
	var in struct {
		DID     string `json:"did"`
		Domain  string `json:"domain"`
		ClaimID string `json:"claim_id"`
	}
	if !decodeAccountsRequest(w, r, &in) || !didpkg.Valid(in.DID) || !isValidDomain(in.Domain) || len(in.ClaimID) != 64 {
		http.Error(w, "invalid domain claim", http.StatusBadRequest)
		return
	}
	if _, err := hex.DecodeString(in.ClaimID); err != nil {
		http.Error(w, "invalid domain claim", http.StatusBadRequest)
		return
	}
	in.Domain = strings.ToLower(in.Domain)
	if authorize != nil {
		if err := authorize(r.Context(), in.DID, in.Domain, in.ClaimID); err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, ErrInboxDomainNotAuthorized) {
				status = http.StatusForbidden
			}
			http.Error(w, "domain authorization unavailable", status)
			return
		}
	}
	keys, err := provision(r.Context(), in.DID, in.Domain, in.ClaimID, func() (relaystore.DomainSigningKeys, error) {
		var out relaystore.DomainSigningKeys
		k, err := relay.GenerateDKIMKeys("atmos" + in.ClaimID[:12])
		if err != nil {
			return out, err
		}
		out.Selector = k.Selector
		out.RSA, err = x509.MarshalPKCS8PrivateKey(k.RSAPriv)
		if err != nil {
			return out, err
		}
		out.Ed, err = x509.MarshalPKCS8PrivateKey(k.EdPriv)
		return out, err
	})
	if err != nil {
		writeAccountHandoffError(w, err)
		return
	}
	k, err := relay.DKIMKeysFromStored(keys.Selector, keys.RSA, keys.Ed)
	if err != nil {
		writeAccountHandoffError(w, err)
		return
	}
	rsa, ed := k.RSADNSRecord(), k.EdDNSRecord()
	_, rsaPublic, _ := strings.Cut(rsa, "p=")
	_, edPublic, _ := strings.Cut(ed, "p=")
	writeJSON(w, http.StatusOK, map[string]any{
		"selector": k.Selector, "dkim_rsa_public": rsaPublic, "dkim_ed_public": edPublic,
		"dns_records": []map[string]string{
			{"type": "TXT", "name": k.RSASelectorName() + "._domainkey." + in.Domain, "value": rsa},
			{"type": "TXT", "name": k.EdSelectorName() + "._domainkey." + in.Domain, "value": ed},
		},
	})
}

func (a *API) cleanupAccountMail(w http.ResponseWriter, r *http.Request, did string) {
	var c relaystore.AccountCleanup
	if !didpkg.Valid(did) || !decodeAccountsRequest(w, r, &c) || c.OperationID == "" || len(c.OperationID) > 128 ||
		(c.Kind != "delete" && c.Kind != "gdpr" && c.Kind != "domain") {
		http.Error(w, "invalid account cleanup", http.StatusBadRequest)
		return
	}
	var anonDID string
	var recipient func(string) string
	if c.Kind == "gdpr" {
		if _, err := gdpr.RequireSalt(); err != nil {
			writeAccountHandoffError(w, err)
			return
		}
		anonDID = gdpr.AnonymizeDID(did)
		recipient = func(address string) string { return gdpr.AnonymizeRecipient(did, address) }
	}
	if err := a.store.CleanupAccountMail(r.Context(), did, c, anonDID, recipient); err != nil {
		writeAccountHandoffError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"done": true})
}

func (a *API) applyAccountEffect(w http.ResponseWriter, r *http.Request) {
	var e relaystore.AccountEffect
	if !decodeAccountsRequest(w, r, &e) || e.ID <= 0 || !didpkg.Valid(e.DID) {
		http.Error(w, "invalid account effect", http.StatusBadRequest)
		return
	}
	if e.IsNotice() {
		if !e.ValidNotice() || e.Domain != "" && !isValidDomain(e.Domain) {
			http.Error(w, "invalid account notice", http.StatusBadRequest)
			return
		}
	} else if e.Kind != "domain.verified" && e.Kind != "member.status" {
		http.Error(w, "unknown account effect kind", http.StatusBadRequest)
		return
	}
	if err := a.store.ApplyAccountEffect(r.Context(), e); err != nil {
		writeAccountHandoffError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"applied": true})
}

func writeAccountHandoffError(w http.ResponseWriter, err error) {
	if errors.Is(err, relaystore.ErrAccountHandoffConflict) || errors.Is(err, relaystore.ErrAccountDeleting) || errors.Is(err, relaystore.ErrDomainInboxActive) {
		http.Error(w, "account handoff conflicts with current ownership", http.StatusConflict)
		return
	}
	http.Error(w, "account handoff unavailable", http.StatusServiceUnavailable)
}
