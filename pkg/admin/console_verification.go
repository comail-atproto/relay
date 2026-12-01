// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	domainctl "github.com/comail-atproto/comail-relay/pkg/domain"
	"github.com/comail-atproto/comail-relay/pkg/enroll"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type VerifyStateResponse struct {
	Domain string `json:"domain"`
	DID    string `json:"did"`
	Handle string `json:"handle,omitempty"`
	Phase  string `json:"phase"`

	// Token identifies the pending enrollment for the verify POST; empty once verified.
	Token string `json:"token,omitempty"`

	// ExpiresAt is the pending enrollment's RFC3339 UTC expiry, empty once
	// verified or when the pending row is missing.
	ExpiresAt string `json:"expiresAt,omitempty"`

	// Records contains enrollment and control TXT records while pending,
	// adding DKIM, SPF, and DMARC after registration.
	Records VerifyStateRecords `json:"records"`

	// MarqueDetected reports an at.marque.domain/<domain> record in the user's PDS.
	// Lookup failure yields false.
	MarqueDetected bool `json:"marqueDetected"`

	// HandleMatchesDomain is a case-insensitive comparison with the session handle.
	// A match proves control without a required TXT record.
	HandleMatchesDomain bool `json:"handleMatchesDomain"`

	// VerificationChecked makes live per-record DNS verdicts meaningful.
	// It is false while pending or without a wired verifier.
	VerificationChecked bool `json:"verificationChecked"`

	// DKIMSelector is the base selector minted by /admin/enroll, empty while pending.
	DKIMSelector string `json:"dkimSelector,omitempty"`

	// AttestationPublishURL is /api/v1/account/domains/{domain}/publish-attestation
	// after registration; its response supplies the PDS authorization URL.
	AttestationPublishURL string `json:"attestationPublishURL,omitempty"`

	// AttestationPublished tracks completed publication of email.atmos.attestation/<domain>.
	// It is false before registration.
	AttestationPublished bool `json:"attestationPublished"`

	// Error contains an enrollment-expiry or relay rejection message, omitted on success.
	Error string `json:"error,omitempty"`
}

// VerifyStateRecords hides nil records. Pending includes enrollment and
// control TXT records; verified adds DKIMRSA, DKIMEd, SPF, and DMARC.
type VerifyStateRecords struct {
	AtmosVerify *VerifyStateRecord `json:"atmosVerify,omitempty"`
	// AtmosControl and AtprotoControl are accepted TXT proofs alongside handle authority.
	// A matching handle makes neither required. Existing dns-txt verification
	// keeps AtprotoControl required; otherwise AtmosControl is primary.
	AtmosControl   *VerifyStateRecord `json:"atmosControl,omitempty"`
	AtprotoControl *VerifyStateRecord `json:"atprotoControl,omitempty"`
	DKIMRSA        *VerifyStateRecord `json:"dkimRsa,omitempty"`
	DKIMEd         *VerifyStateRecord `json:"dkimEd,omitempty"`
	SPF            *VerifyStateRecord `json:"spf,omitempty"`
	DMARC          *VerifyStateRecord `json:"dmarc,omitempty"`
}

// VerifyStateRecord describes a record's expected name, type, and value.
// Verified requires VerificationChecked except AtmosVerify, which uses
// member-domain row presence.
type VerifyStateRecord struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	ExpectedValue string `json:"expectedValue"`
	Required      bool   `json:"required"`
	Verified      bool   `json:"verified"`
}

func (a *API) serveConsoleVerifyState(w http.ResponseWriter, r *http.Request, domain string) {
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
	if md != nil && md.DID != verified.DID {
		writeError(w, http.StatusNotFound, sentinelMemberDomainNotFoundKey)
		return
	}
	if md != nil {
		writeJSON(w, http.StatusOK, a.buildVerifyStateVerified(r.Context(), verified.DID, verified.Handle, md))
		return
	}
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	writeJSON(w, http.StatusOK, a.buildVerifyStatePending(r.Context(), verified.DID, verified.Handle, domain, token))
}

// buildVerifyStatePending exposes challenge and control records. Unusable
// tokens leave the expected challenge value empty and set the restart error.
func (a *API) buildVerifyStatePending(ctx context.Context, did, handle, domain, token string) VerifyStateResponse {
	resp := VerifyStateResponse{
		Domain:              domain,
		DID:                 did,
		Handle:              handle,
		Phase:               "pending",
		Token:               token,
		HandleMatchesDomain: handle != "" && strings.EqualFold(handle, domain),
	}

	pending, expectedValue, errMsg := a.resolvePendingForState(ctx, did, domain, token)
	resp.Error = errMsg

	resp.Records.AtmosVerify = &VerifyStateRecord{
		Name:          enroll.RecordName(domain),
		Type:          "TXT",
		ExpectedValue: expectedValue,
		Required:      true,
		Verified:      false,
	}

	// Marque detection controls the publishing banner, not DNS proof choice.
	resp.MarqueDetected = a.detectMarqueForState(ctx, did, domain)

	// Without a registered domain or a control check, recommend _atmos-control
	// when the handle differs from the domain. A matching handle makes both
	// control records optional.
	a.buildControlRecords(&resp.Records, domain, did,
		resp.HandleMatchesDomain, !resp.HandleMatchesDomain)

	if pending != nil && !pending.ExpiresAt.IsZero() {
		resp.ExpiresAt = pending.ExpiresAt.UTC().Format(time.RFC3339)
	}

	return resp
}

// detectMarqueForState bounds the probe to three seconds and returns its
// verdict, logging any error. No detector returns false.
func (a *API) detectMarqueForState(ctx context.Context, did, domain string) bool {
	if a.consoleDomain.MarqueDetector == nil {
		return false
	}
	mctx, mcancel := context.WithTimeout(ctx, 3*time.Second)
	detected, err := a.consoleDomain.MarqueDetector.Detect(mctx, did, "", domain)
	mcancel()
	if err != nil {
		log.Printf("api.verify_state: did=%s domain=%s marque_detect_error=%v", loghash.ForLog(did), domain, err)
	}
	return detected
}

// buildControlRecords always exposes both accepted TXT proofs. A matching
// handle makes both optional. Otherwise atmosControlCanonical selects
// _atmos-control as required; false keeps _atproto required. These display
// flags do not change which proofs the verifier accepts.
func (a *API) buildControlRecords(recs *VerifyStateRecords, domain, did string, handleMatch, atmosControlCanonical bool) {
	atmosRequired := !handleMatch && atmosControlCanonical
	atprotoRequired := !handleMatch && !atmosControlCanonical

	recs.AtmosControl = &VerifyStateRecord{
		Name:          domainctl.ControlRecordName(domain),
		Type:          "TXT",
		ExpectedValue: "did=" + did,
		Required:      atmosRequired,
		Verified:      false,
	}

	recs.AtprotoControl = &VerifyStateRecord{
		Name:          "_atproto." + domain,
		Type:          "TXT",
		ExpectedValue: "did=" + did,
		Required:      atprotoRequired,
		Verified:      false,
	}
}

// resolvePendingForState validates the token's DID, domain and nonzero
// expiry. Unusable tokens and lookup errors return the same restart error;
// a valid row supplies both its expiry and the TXT challenge value.
func (a *API) resolvePendingForState(ctx context.Context, did, domain, token string) (*relaystore.PendingEnrollment, string, string) {
	const restartMsg = "Your enrollment has expired — please restart from the dashboard."
	if token == "" {
		return nil, "", restartMsg
	}
	pending, err := a.store.GetPendingEnrollment(ctx, token)
	if err != nil {
		log.Printf("api.verify_state: did=%s domain=%s pending_lookup_error=%v", loghash.ForLog(did), domain, err)
		return nil, "", restartMsg
	}
	if pending == nil {
		return nil, "", restartMsg
	}
	if !strings.EqualFold(pending.DID, did) || !strings.EqualFold(pending.Domain, domain) {
		log.Printf("api.verify_state: did=%s domain=%s pending_owner_mismatch token_did=%s token_domain=%s",
			loghash.ForLog(did), domain, loghash.ForLog(pending.DID), pending.Domain)
		return nil, "", restartMsg
	}
	if !pending.ExpiresAt.IsZero() && time.Now().After(pending.ExpiresAt) {
		return nil, "", restartMsg
	}
	return pending, enroll.ExpectedValue(token), ""
}

// buildVerifyStateVerified exposes public DNS values for a registered
// domain and checks configured verifiers. The stored attestation rkey
// controls whether a publish URL is included.
func (a *API) buildVerifyStateVerified(ctx context.Context, did, handle string, md *relaystore.MemberDomain) VerifyStateResponse {
	resp := VerifyStateResponse{
		Domain:               md.Domain,
		DID:                  did,
		Handle:               handle,
		Phase:                "verified",
		DKIMSelector:         md.DKIMSelector,
		AttestationPublished: md.AttestationRkey != "",
		HandleMatchesDomain:  handle != "" && strings.EqualFold(handle, md.Domain),
	}

	// This card describes completed enrollment; it does not recheck the
	// original TXT challenge.
	resp.Records.AtmosVerify = &VerifyStateRecord{
		Name:          enroll.RecordName(md.Domain),
		Type:          "TXT",
		ExpectedValue: "atmos-verify=<verified at enrollment>",
		Required:      true,
		Verified:      true,
	}

	resp.MarqueDetected = a.detectMarqueForState(ctx, did, md.Domain)

	// Keep _atproto as the required proof when the verifier confirms control
	// through its dns-txt method. Other methods select _atmos-control unless
	// the handle matches the domain.
	var controlVerified, verifiedViaAtproto bool
	if a.consoleDomain.ControlVerifier != nil {
		vctx, vcancel := context.WithTimeout(ctx, a.consoleDomain.Timeout)
		ok, method, err := a.consoleDomain.ControlVerifier.Verify(vctx, did, md.Domain)
		vcancel()
		if err != nil {
			log.Printf("api.verify_state: did=%s domain=%s domain_control_verify_error=%v", loghash.ForLog(did), md.Domain, err)
		}
		controlVerified = ok
		verifiedViaAtproto = ok && method == "dns-txt"
		resp.VerificationChecked = true
	}

	a.buildControlRecords(&resp.Records, md.Domain, did,
		resp.HandleMatchesDomain, !resp.HandleMatchesDomain && !verifiedViaAtproto)

	// The control verdict accepts any supported proof, so it applies to both
	// record cards rather than proving each TXT independently.
	if resp.Records.AtmosControl != nil {
		resp.Records.AtmosControl.Verified = controlVerified
	}
	if resp.Records.AtprotoControl != nil {
		resp.Records.AtprotoControl.Verified = controlVerified
	}

	resp.Records.SPF = &VerifyStateRecord{
		Name:          md.Domain,
		Type:          "TXT",
		ExpectedValue: buildSPFValue(a.consoleDomain.RelayPublicIP),
		Required:      true,
	}
	resp.Records.DMARC = &VerifyStateRecord{
		Name:          "_dmarc." + md.Domain,
		Type:          "TXT",
		ExpectedValue: buildDMARCValue(md.ContactEmail),
		Required:      true,
	}

	var storedKeys *relay.DKIMKeys

	// Derive public DKIM records from stored keys. Missing or malformed key
	// material omits the cards without failing the response.
	if md.DKIMSelector != "" && len(md.DKIMRSAPriv) > 0 && len(md.DKIMEdPriv) > 0 {
		keys, err := relay.DKIMKeysFromStored(md.DKIMSelector, md.DKIMRSAPriv, md.DKIMEdPriv)
		if err != nil {
			log.Printf("api.verify_state: did=%s domain=%s dkim_derive_error=%v", loghash.ForLog(did), md.Domain, err)
		} else {
			storedKeys = keys
			resp.Records.DKIMRSA = &VerifyStateRecord{
				Name:          fmt.Sprintf("%s._domainkey.%s", keys.RSASelectorName(), md.Domain),
				Type:          "TXT",
				ExpectedValue: keys.RSADNSRecord(),
				Required:      true,
			}
			resp.Records.DKIMEd = &VerifyStateRecord{
				Name:          fmt.Sprintf("%s._domainkey.%s", keys.EdSelectorName(), md.Domain),
				Type:          "TXT",
				ExpectedValue: keys.EdDNSRecord(),
				Required:      true,
			}
		}
	}

	// The general DNS verifier supplies SPF and DMARC verdicts. DKIM records
	// use the separate key-matching check below. VerificationChecked signals a
	// verification attempt, not success for all records.
	if a.consoleDomain.DNSVerifier != nil && md.DKIMSelector != "" {
		vctx, vcancel := context.WithTimeout(ctx, a.consoleDomain.Timeout)
		selectors := []string{md.DKIMSelector + "r", md.DKIMSelector + "e"}
		res := a.consoleDomain.DNSVerifier.Verify(vctx, md.Domain, selectors)
		vcancel()
		if resp.Records.SPF != nil {
			resp.Records.SPF.Verified = res.SPF
		}
		if resp.Records.DMARC != nil {
			resp.Records.DMARC.Verified = res.DMARC
		}

		resp.VerificationChecked = true
	}

	if storedKeys != nil {
		check := a.consoleDomain.DKIMDNSCheck
		if check == nil {
			check = relay.CheckDKIMDNS
		}
		vctx, cancel := context.WithTimeout(ctx, a.consoleDomain.Timeout)
		result := check(vctx, md.Domain, storedKeys)
		cancel()
		if result != nil {
			resp.Records.DKIMRSA.Verified = result.RSAMatch
			resp.Records.DKIMEd.Verified = result.EdMatch
			resp.VerificationChecked = true
		}
	}

	if !resp.AttestationPublished {
		resp.AttestationPublishURL = "/api/v1/account/domains/" + md.Domain + "/publish-attestation"
	}

	return resp
}
