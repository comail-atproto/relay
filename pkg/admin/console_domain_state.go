// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/dns"
	domainctl "github.com/comail-atproto/comail-relay/pkg/domain"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type ConsoleDomainDependencies struct {
	MarquePurchaseLister MarquePurchaseLister
	DNSVerifier          interface {
		Verify(context.Context, string, []string) dns.Result
	}
	ControlVerifier interface {
		Verify(context.Context, string, string) (bool, string, error)
		AtprotoConflict(context.Context, string, string) (string, bool)
	}
	LabelReverifier interface {
		ForceReverify(context.Context, string) error
	}
	MarqueDetector interface {
		Detect(context.Context, string, string, string) (bool, error)
		DetectDNSPublished(context.Context, string, string, string, string) (bool, error)
	}
	DKIMDNSCheck  func(context.Context, string, *relay.DKIMKeys) *relay.DKIMDNSResult
	RelayPublicIP string
	Timeout       time.Duration
}

// SetConsoleDomainDependencies installs read-side dependencies before serving.
func (a *API) SetConsoleDomainDependencies(deps ConsoleDomainDependencies) {
	if deps.Timeout <= 0 {
		deps.Timeout = 4 * time.Second
	}
	a.consoleDomain = deps
}

func (a *API) serveConsoleDomainState(w http.ResponseWriter, r *http.Request, domain string) {
	verified, ok := buildersAccountSession(r)
	if !ok {
		http.Error(w, "account proof required", http.StatusUnauthorized)
		return
	}
	did, handle := verified.DID, verified.Handle
	md, err := a.store.GetMemberDomain(r.Context(), domain)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error")
		return
	}
	if md == nil || md.DID != did {
		writeError(w, http.StatusNotFound, sentinelMemberDomainNotFoundKey)
		return
	}
	// Derive public records from stored keys. Parse errors leave the values empty
	// without failing the detail response.
	resp := ConsoleDomainState{
		Domain:               md.Domain,
		DID:                  did,
		Handle:               handle,
		CreatedAt:            md.CreatedAt.Format("2006-01-02"),
		DKIMSelector:         md.DKIMSelector,
		AttestationPublished: md.AttestationRkey != "",
		AttestationRkey:      md.AttestationRkey,
		ContactEmail:         md.ContactEmail,
		RelayPublicIP:        a.consoleDomain.RelayPublicIP,
	}
	if md.DKIMSelector != "" && len(md.DKIMRSAPriv) > 0 && len(md.DKIMEdPriv) > 0 {
		keys, err := relay.DKIMKeysFromStored(md.DKIMSelector, md.DKIMRSAPriv, md.DKIMEdPriv)
		if err != nil {
			log.Printf("api.domain_detail: did=%s domain=%s dkim_derive_error=%v", loghash.ForLog(did), md.Domain, err)
		} else {
			resp.DKIMRSAName = fmt.Sprintf("%s._domainkey.%s", keys.RSASelectorName(), md.Domain)
			resp.DKIMEdName = fmt.Sprintf("%s._domainkey.%s", keys.EdSelectorName(), md.Domain)
			resp.DKIMRSARecord = keys.RSADNSRecord()
			resp.DKIMEdRecord = keys.EdDNSRecord()
		}
	}

	resp.SPFValue = buildSPFValue(a.consoleDomain.RelayPublicIP)
	resp.DMARCValue = buildDMARCValue(md.ContactEmail)

	// Run live DNS checks only with a verifier and stored selector.
	// Other checks below can independently set VerificationChecked.
	if a.consoleDomain.DNSVerifier != nil && md.DKIMSelector != "" {
		vctx, vcancel := context.WithTimeout(r.Context(), a.consoleDomain.Timeout)
		selectors := []string{md.DKIMSelector + "r", md.DKIMSelector + "e"}
		res := a.consoleDomain.DNSVerifier.Verify(vctx, md.Domain, selectors)
		vcancel()
		// DKIM health comes from the stored-key comparison below, not record presence.
		resp.SPFVerified = res.SPF
		resp.DMARCVerified = res.DMARC
		resp.MXVerified = res.MX
		for _, record := range res.MXRecords {
			resp.MXRecords = append(resp.MXRecords, DomainDetailMXRecord{
				Host:       record.Host,
				Preference: record.Preference,
			})
		}
		resp.VerificationChecked = true
		// Pass through failure strings; the JSON field is omitted when empty.
		resp.VerificationFailures = res.Failures
	}

	// Control proof can come from the handle, _atmos-control, or _atproto.
	// Remember verified _atproto proof so the UI can keep it as the primary record.
	var verifiedViaAtproto bool
	if a.consoleDomain.ControlVerifier != nil {
		vctx, vcancel := context.WithTimeout(r.Context(), a.consoleDomain.Timeout)
		ok, method, err := a.consoleDomain.ControlVerifier.Verify(vctx, did, md.Domain)
		if err != nil {
			log.Printf("api.domain_detail: did=%s domain=%s domain_control_verify_error=%v", loghash.ForLog(did), md.Domain, err)
		}
		resp.DomainControlVerified = ok
		resp.VerificationChecked = true
		// dns-txt identifies a verified _atproto proof.
		verifiedViaAtproto = ok && method == "dns-txt"

		// Always include _atmos-control guidance when a control verifier is wired.
		resp.AtmosControlHost = domainctl.ControlRecordName(md.Domain)
		resp.AtmosControlValue = "did=" + did

		// An _atproto record held by another DID is informational: _atmos-control
		// can still prove control. Probe for conflicts only on the unverified path.
		if !ok {
			if other, conflict := a.consoleDomain.ControlVerifier.AtprotoConflict(vctx, did, md.Domain); conflict {
				resp.DomainControlConflictDID = other
			}
		}
		vcancel()
	}

	// A configured reverifier makes the relabel action available.
	resp.CanForceRelabel = a.consoleDomain.LabelReverifier != nil

	// The labeler's stored verification status is separate from live DNS results.
	// A missing querier or query error leaves these fields empty.
	if a.labelChecker != nil {
		vctx, vcancel := context.WithTimeout(r.Context(), a.consoleDomain.Timeout)
		states, err := a.labelChecker.QueryVerificationState(vctx, did)
		vcancel()
		if err != nil {
			log.Printf("api.domain_detail: did=%s domain=%s verification_state_error=%v", loghash.ForLog(did), md.Domain, err)
		} else if st, ok := states[md.Domain]; ok {
			resp.VerificationStatus = st.Status
			resp.VerificationFailureKind = st.FailureKind
			resp.VerificationReason = st.Reason
			resp.VerificationAttemptCount = st.AttemptCount
			resp.NextCheckAt = st.NextCheckAt
		}
	}

	// A matching handle can prove control without a TXT record.
	resp.HandleMatchesDomain = handle != "" && strings.EqualFold(handle, md.Domain)

	resp.DMARCHealthEnabled = true

	// A failed test-result lookup logs and omits the optional results.
	resp.SendTestResults = a.consoleSendTestRows(r.Context(), md.Domain)

	// Active members check DNS against stored keys when those keys parse.
	// Missing or unparseable key material retains the legacy allowed result.
	var dkimCheck *relay.DKIMDNSResult
	resp.CanTestSend, resp.CanTestSendReason, dkimCheck = consoleCanTestSend(r.Context(), a.store, did, md, a.consoleDomain.DKIMDNSCheck)
	if dkimCheck != nil {
		resp.DKIMVerified = dkimCheck.Healthy()
		resp.VerificationChecked = true
		resp.DKIMDNS = &DomainDKIMDNS{
			RSA:     dkimDNSVerdict(dkimCheck.RSAMatch, dkimCheck.RSALookupOK, dkimCheck.RSAMissing),
			Ed25519: dkimDNSVerdict(dkimCheck.EdMatch, dkimCheck.EdLookupOK, dkimCheck.EdMissing),
		}
	}

	// Attestation timestamps use an optional store interface; unavailable reads stay empty.
	if state, err := a.store.GetAttestationState(r.Context(), md.Domain); err == nil && state != nil && !state.PublishedAt.IsZero() {
		resp.AttestationPublishedAt = state.PublishedAt.UTC().Format(time.RFC3339)
	}

	// Bound the PDS probe so detection cannot hold up the detail response.
	if a.consoleDomain.MarqueDetector != nil {
		mctx, mcancel := context.WithTimeout(r.Context(), 3*time.Second)
		detected, err := a.consoleDomain.MarqueDetector.Detect(mctx, did, "", md.Domain)
		mcancel()
		if err != nil {
			log.Printf("api.domain_detail: did=%s domain=%s marque_detect_error=%v", loghash.ForLog(did), md.Domain, err)
		}
		resp.MarqueDetected = detected

		// Only check published DNS after detecting the Marque domain registration.
		if detected {
			dctx, dcancel := context.WithTimeout(r.Context(), 3*time.Second)
			// Check that published records contain this selector's DKIM pair, not just an rkey.
			dnsPublished, derr := a.consoleDomain.MarqueDetector.DetectDNSPublished(dctx, did, "", md.Domain, md.DKIMSelector)
			dcancel()
			if derr != nil {
				log.Printf("api.domain_detail: did=%s domain=%s marque_dns_detect_error=%v", loghash.ForLog(did), md.Domain, derr)
			}
			log.Printf("api.domain_detail: did=%s domain=%s marque_dns_published=%v", loghash.ForLog(did), md.Domain, dnsPublished)
			resp.MarqueDNSPublished = dnsPublished
		} else {
			log.Printf("api.domain_detail: did=%s domain=%s marque_detected=false (skipping DNS probe)", loghash.ForLog(did), md.Domain)
		}
	}

	// Keep _atproto primary when it already proves control. A matching handle
	// needs neither TXT record as primary; otherwise recommend _atmos-control.
	// Marque detection does not change this choice.
	resp.AtmosControlCanonical = !resp.HandleMatchesDomain && !verifiedViaAtproto

	// The shared DID label query bounds lookup time and leaves state unknown on failure.
	sum := a.consoleLabels(r.Context(), did,
		fmt.Sprintf("api.domain_detail: did=%s domain=%s", loghash.ForLog(did), md.Domain))
	resp.LabelsKnown = sum.Known
	resp.HasOperatorLabel = sum.HasOperator
	resp.HasRelayLabel = sum.HasRelay

	// Account-wide sending decision, so the domain
	// page agrees with the account banner. Ownership was checked above.
	resp.Safety = a.MemberSendingSafety(r.Context(), did)

	writeJSON(w, http.StatusOK, resp)
}

type DomainDKIMDNS struct {
	RSA     string `json:"rsa"`
	Ed25519 string `json:"ed25519"`
}

// DomainDetailResponse contains owned-domain DNS records, attestation,
// verification, and label state for GET /api/v1/account/domains/{domain}.
type ConsoleDomainState struct {
	Domain                 string `json:"domain"`
	DID                    string `json:"did"`
	Handle                 string `json:"handle,omitempty"`
	CreatedAt              string `json:"createdAt"`
	DKIMSelector           string `json:"dkimSelector,omitempty"`
	DKIMRSAName            string `json:"dkimRsaName,omitempty"`
	DKIMRSARecord          string `json:"dkimRsaRecord,omitempty"`
	DKIMEdName             string `json:"dkimEdName,omitempty"`
	DKIMEdRecord           string `json:"dkimEdRecord,omitempty"`
	SPFValue               string `json:"spfValue"`
	DMARCValue             string `json:"dmarcValue"`
	RelayPublicIP          string `json:"relayPublicIP,omitempty"`
	AttestationPublished   bool   `json:"attestationPublished"`
	AttestationRkey        string `json:"attestationRkey,omitempty"`
	AttestationPublishedAt string `json:"attestationPublishedAt,omitempty"`
	HasOperatorLabel       bool   `json:"hasOperatorLabel"`
	HasRelayLabel          bool   `json:"hasRelayLabel"`
	LabelsKnown            bool   `json:"labelsKnown"`
	ContactEmail           string `json:"contactEmail,omitempty"`

	// Safety is the same account-level sending decision AccountResponse
	// carries, repeated here so the domain page can
	// agree with the account banner without a second request. It describes
	// the whole account, not this domain alone. Omitted when the binary has
	// no safety source wired.
	Safety *MemberSafetyStatus `json:"safety,omitempty"`
	// MarqueDetected reports an at.marque.domain/<domain> record in the user's PDS.
	// Lookup failure yields false.
	MarqueDetected bool `json:"marqueDetected"`

	// MarqueDNSPublished requires the current selector's RSA and Ed25519 records
	// in the PDS DNS bundle. Lookup failure yields false.
	MarqueDNSPublished bool `json:"marqueDNSPublished"`

	// Sending-DNS checks. DKIMVerified requires both stored signing keys
	// to match live DNS; DKIMDNS holds the individual lookup verdicts.
	// SPF, DMARC, and MX retain the DNS verifier's checks.
	VerificationChecked bool                   `json:"verificationChecked"`
	DKIMDNS             *DomainDKIMDNS         `json:"dkimDNS,omitempty"`
	DKIMVerified        bool                   `json:"dkimVerified"`
	SPFVerified         bool                   `json:"spfVerified"`
	DMARCVerified       bool                   `json:"dmarcVerified"`
	MXVerified          bool                   `json:"mxVerified"`
	MXRecords           []DomainDetailMXRecord `json:"mxRecords,omitempty"`

	// VerificationFailures contains dns.Verifier.Result.Failures, omitted when
	// verification did not run or no failures were reported. MX failures remain
	// in this list even though the labeler's CriticalPass ignores MX; clients filter them.
	VerificationFailures []string `json:"verificationFailures,omitempty"`

	// DomainControlVerified reports accepted handle authority, _atmos-control,
	// or _atproto TXT proof. False is the pending default.
	DomainControlVerified bool `json:"domainControlVerified"`

	// DomainControlConflictDID reports another DID occupying _atproto.<domain>.
	// It is informational: _atmos-control provides an independent proof.
	DomainControlConflictDID string `json:"domainControlConflictDid,omitempty"`

	// AtmosControlHost and AtmosControlValue are _atmos-control.<domain> and
	// did=<member DID>. They are constructed for every enrolled domain without DNS lookup.
	AtmosControlHost  string `json:"atmosControlHost,omitempty"`
	AtmosControlValue string `json:"atmosControlValue,omitempty"`

	// AtmosControlCanonical selects the UI's primary record when the handle
	// differs from the domain and verification method is not dns-txt. Existing
	// _atproto verification keeps that record primary. All control proofs remain accepted.
	AtmosControlCanonical bool `json:"atmosControlCanonical"`

	// CanForceRelabel reports a wired LabelReverifier. The UI also requires
	// its DNS checks to pass before offering the re-label action.
	CanForceRelabel bool `json:"canForceRelabel"`

	// VerificationStatus is pending, verified, or failed, read from the labeler
	// via email.atmos.getVerificationStatus. These persisted fields are separate
	// from the live DNS checks above and omitted when the labeler is unavailable.
	VerificationStatus string `json:"verificationStatus,omitempty"`
	// VerificationFailureKind is "" | "transient" | "action_required";
	// only meaningful when VerificationStatus == "failed".
	VerificationFailureKind string `json:"verificationFailureKind,omitempty"`
	// VerificationReason is the labeler's last_error, empty when pending or verified.
	VerificationReason string `json:"verificationReason,omitempty"`
	// VerificationAttemptCount counts consecutive reconciler attempts since the last success.
	VerificationAttemptCount int `json:"verificationAttemptCount,omitempty"`
	// NextCheckAt is the next scheduled evaluation in RFC3339, or empty when due or unset.
	NextCheckAt string `json:"nextCheckAt,omitempty"`

	// HandleMatchesDomain is a case-insensitive comparison with the session handle.
	// A match proves control without a required TXT record.
	HandleMatchesDomain bool `json:"handleMatchesDomain"`

	// CanTestSend requires an active member. When stored DKIM keys parse,
	// their DNS records must match; missing or unparseable keys retain the
	// legacy allowed result. CanTestSendReason explains a denied result.
	CanTestSend       bool   `json:"canTestSend"`
	CanTestSendReason string `json:"canTestSendReason,omitempty"`

	// SendTestResults lists stored per-receiver outcomes, omitted when none
	// are returned. Availability of the test-send action is checked separately.
	SendTestResults []DomainDetailTestResult `json:"sendTestResults,omitempty"`

	// DMARCHealthEnabled is true for overview navigation.
	DMARCHealthEnabled bool `json:"dmarcHealthEnabled"`
}

// DomainDetailMXRecord is one live MX record observed by the verifier.
// It remains informational unless the domain is configured to receive.
type DomainDetailMXRecord struct {
	Host       string `json:"host"`
	Preference uint16 `json:"preference"`
}

// DomainDetailTestResult is a per-receiver outcome: delivered, bounced, deferred, or queued.
type DomainDetailTestResult struct {
	Receiver string `json:"receiver"`
	SentAt   string `json:"sentAt"`
	State    string `json:"state"`
}

func consoleCanTestSend(ctx context.Context, store *relaystore.Store, did string, md *relaystore.MemberDomain, check func(context.Context, string, *relay.DKIMKeys) *relay.DKIMDNSResult) (bool, string, *relay.DKIMDNSResult) {
	if check == nil {
		check = relay.CheckDKIMDNS
	}
	member, err := store.GetMember(ctx, did)
	if err != nil || member == nil {
		return false, "unable to verify account status", nil
	}
	if member.Status != relaystore.StatusActive {
		return false, "test sending is available after your account is approved", nil
	}
	if md.DKIMSelector != "" && len(md.DKIMRSAPriv) > 0 && len(md.DKIMEdPriv) > 0 {
		keys, err := relay.DKIMKeysFromStored(md.DKIMSelector, md.DKIMRSAPriv, md.DKIMEdPriv)
		if err == nil {
			dnsResult := check(ctx, md.Domain, keys)
			if !dnsResult.Healthy() {
				if (!dnsResult.RSAMatch && !dnsResult.RSALookupOK) || (!dnsResult.EdMatch && !dnsResult.EdLookupOK) {
					return false, "Comail could not read both DKIM records. Try checking again.", dnsResult
				}
				return false, "DKIM records do not match — fix your DNS before sending", dnsResult
			}
			return true, "", dnsResult
		}
	}
	return true, "", nil
}

type labelSummary struct {
	// Known is false for an unwired querier or a returned error.
	Known       bool
	HasOperator bool
	HasRelay    bool
	// Negation-aware queries determine effective clean-sender status; the basic
	// fallback uses the active values supplied by its querier.
	HasCleanSender bool
	// Raw contains the active label values used for the account label list.
	Raw []string
}

func (a *API) consoleLabels(ctx context.Context, did, logCtx string) labelSummary {
	if a.labelChecker == nil {
		return labelSummary{}
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	labels, err := a.labelChecker.QueryLabelsWithStatus(lctx, did)
	if err != nil {
		log.Printf("%s query_labels_error=%v", logCtx, err)
		return labelSummary{}
	}
	sum := labelSummary{Known: true}
	for _, label := range labels {
		if label.Neg {
			continue
		}
		sum.Raw = append(sum.Raw, label.Val)
		switch label.Val {
		case "verified-mail-operator":
			sum.HasOperator = true
		case "relay-member":
			sum.HasRelay = true
		case "clean-sender":
			sum.HasCleanSender = true
		}
	}
	return sum
}

func buildSPFValue(relayPublicIP string) string {
	if relayPublicIP == "" {
		return "v=spf1 -all"
	}
	return fmt.Sprintf("v=spf1 ip4:%s -all", relayPublicIP)
}

// buildDMARCValue recommends quarantine, which the labeler accepts.
// Reports always include the relay mailbox and an optional contact mailbox
// so both manual and Marque publishing populate the DMARC dashboard.
func buildDMARCValue(contactEmail string) string {
	return fmt.Sprintf("v=DMARC1; p=quarantine; %s;", joinRUAMailtos(dmarcRUARecipients(contactEmail)))
}

const DefaultDMARCReportingMailbox = "postmaster@atmos.email"

func dmarcRUARecipients(contactEmail string) []string {
	c := strings.TrimSpace(contactEmail)
	if c == "" || strings.EqualFold(c, DefaultDMARCReportingMailbox) {
		return []string{DefaultDMARCReportingMailbox}
	}
	return []string{c, DefaultDMARCReportingMailbox}
}

// joinRUAMailtos renders a comma-separated rua= tag, skipping empty entries.
func joinRUAMailtos(recipients []string) string {
	uris := make([]string, 0, len(recipients))
	for _, m := range recipients {
		if m = strings.TrimSpace(m); m != "" {
			uris = append(uris, "mailto:"+m)
		}
	}
	return "rua=" + strings.Join(uris, ",")
}

func dkimDNSVerdict(match, lookupOK, missing bool) string {
	if match {
		return "match"
	}
	if missing {
		return "missing"
	}
	if lookupOK {
		return "mismatch"
	}
	return "unavailable"
}

func (a *API) consoleSendTestRows(ctx context.Context, domain string) []DomainDetailTestResult {
	rows, err := a.store.ListSendTestResults(ctx, domain, 0)
	if err != nil {
		return nil
	}
	result := make([]DomainDetailTestResult, 0, len(rows))
	for _, row := range rows {
		state := "queued"
		if message, err := a.store.GetMessageByMessageID(ctx, row.MessageID); err == nil && message != nil {
			switch message.Status {
			case "sent":
				state = "delivered"
			case "bounced":
				state = "bounced"
			case "deferred":
				state = "deferred"
			}
		}
		result = append(result, DomainDetailTestResult{Receiver: row.Receiver, SentAt: time.Unix(row.SentAt, 0).UTC().Format("2006-01-02 15:04 UTC"), State: state})
	}
	return result
}
