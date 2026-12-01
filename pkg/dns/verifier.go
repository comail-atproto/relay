// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// Resolver abstracts DNS lookups for testing.
type Resolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Result holds the outcome of DNS verification for a mail domain.
type Result struct {
	MX bool
	// MXLookupFailed distinguishes an unavailable lookup from confirmed absence.
	MXLookupFailed bool
	MXRecords      []MXRecord
	SPF            bool
	DKIM           bool
	DMARC          bool
	Failures       []string
}

// MXRecord is the display-safe subset of net.MX returned by verification.
type MXRecord struct {
	Host       string
	Preference uint16
}

// Pass returns true if all required checks passed. MX is intentionally
// excluded: Comail members typically have sending-only
// domains (no inbound mail) and legitimately publish no MX record.
// Pre-#367 the labeler required MX, which silently blocked label
// issuance for every sending-only operator (a member hit this on
// prod 2026-05-08 — DKIM, SPF, DMARC, _atproto all green, labels
// stuck because MX was missing). MX is still scanned so
// operators can audit the failure list, but it no longer gates the
// label.
func (r *Result) Pass() bool {
	return r.SPF && r.DKIM && r.DMARC
}

// CriticalPass returns true if the hard-requirement checks passed (SPF + DKIM).
// DMARC is recommended but not required for delivery.
func (r *Result) CriticalPass() bool {
	return r.SPF && r.DKIM
}

// Verifier checks MX, SPF, DKIM, and DMARC for a domain.
type Verifier struct {
	resolver Resolver
}

// NewVerifier creates a Verifier with the given DNS resolver.
// Pass nil to use the system default resolver.
func NewVerifier(r Resolver) *Verifier {
	if r == nil {
		r = net.DefaultResolver
	}
	return &Verifier{resolver: r}
}

// dnsNameRe matches the allowed DNS-name charset: letters, digits,
// dots, and hyphens only. It is the coarse charset gate used by
// validDNSName; label-level length/structural rules are enforced
// separately so that distinct failure modes (charset vs. length vs.
// empty-label) can be reported without echoing raw input bytes.
var dnsNameRe = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)

// validDNSName reports whether name is a syntactically valid DNS name
// safe to hand to the resolver:
//   - non-empty, total length <= 253 (RFC 1035 §3.1),
//   - only [a-zA-Z0-9.-] (no control chars, whitespace, or punctuation
//     that could be interpreted by the resolver or by log/UI sinks),
//   - each dot-separated label is non-empty and <= 63 octets.
//
// It does NOT validate a trailing dot, mixed-case folding, or PSL
// membership — only what is necessary to prevent malformed input from
// reaching the resolver or the Failures slice (security re-audit #1564).
func validDNSName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	if !dnsNameRe.MatchString(name) {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	return true
}

// validDKIMSelector reports whether selector is safe to splice into a
// <selector>._domainkey.<domain> query name. Selectors are DNS labels
// in this position, so they must satisfy the same charset and
// per-label length rules as a DNS name (a bare label is a single-label
// DNS name). Empty is rejected because checkDKIM treats the empty-list
// case separately.
func validDKIMSelector(selector string) bool {
	return validDNSName(selector)
}

// Verify runs all DNS checks for the given domain and DKIM selectors.
//
// The domain is validated against the DNS-name charset + length rules
// BEFORE any lookup is issued: a malformed domain (illegal chars,
// over-length) would otherwise flow into resolver query names and the
// raw bytes could surface in Result.Failures (a log/UI injection sink).
// On such a domain every check is marked failed and no resolver calls
// are made (security re-audit #1564).
func (v *Verifier) Verify(ctx context.Context, domain string, dkimSelectors []string) Result {
	var r Result

	if !validDNSName(domain) {
		// Do NOT echo the raw domain — it may contain injection chars.
		r.Failures = append(r.Failures,
			"domain rejected: invalid characters or length (DNS name must be <= 253 chars, labels <= 63, [a-zA-Z0-9.-] only)")
		return r
	}

	r.MX = v.checkMX(ctx, domain, &r)
	r.SPF = v.checkSPF(ctx, domain, &r)
	r.DKIM = v.checkDKIM(ctx, domain, dkimSelectors, &r)
	r.DMARC = v.checkDMARC(ctx, domain, &r)

	return r
}

// checkMX verifies at least one MX record exists.
func (v *Verifier) checkMX(ctx context.Context, domain string, r *Result) bool {
	mx, err := v.resolver.LookupMX(ctx, domain)
	if err != nil {
		var dnsErr *net.DNSError
		r.MXLookupFailed = !errors.As(err, &dnsErr) || !dnsErr.IsNotFound
		if r.MXLookupFailed {
			r.Failures = append(r.Failures, "MX: lookup unavailable")
			return false
		}
	}
	if err != nil || len(mx) == 0 {
		r.Failures = append(r.Failures, "no MX records found")
		return false
	}
	for _, record := range mx {
		if record == nil {
			continue
		}
		r.MXRecords = append(r.MXRecords, MXRecord{
			Host:       record.Host,
			Preference: record.Pref,
		})
	}
	if len(r.MXRecords) == 0 {
		r.Failures = append(r.Failures, "no MX records found")
		return false
	}
	return true
}

// checkSPF requires exactly one syntactically valid, non-open SPF policy.
func (v *Verifier) checkSPF(ctx context.Context, domain string, r *Result) bool {
	records, err := v.resolver.LookupTXT(ctx, domain)
	if err != nil {
		r.Failures = append(r.Failures, "SPF: TXT lookup failed")
		return false
	}
	var selected []string
	for _, txt := range records {
		if IsSPFRecord(txt) {
			selected = append(selected, txt)
		}
	}
	if len(selected) != 1 {
		r.Failures = append(r.Failures, "SPF: expected exactly one v=spf1 record")
		return false
	}
	if _, err := ParseSPFRecord(selected[0]); err != nil {
		r.Failures = append(r.Failures, "SPF: "+err.Error())
		return false
	}
	return true
}

// checkDKIM verifies every declared selector has one usable DKIM public key.
//
// Each selector is validated against the DNS-label charset + length
// rules BEFORE any LookupTXT is issued: a malformed selector (illegal
// chars, empty labels, over-length) would otherwise be spliced into
// the query name and the raw bytes could surface in Result.Failures
// (a log/UI injection sink). A rejected selector is marked failed and
// its raw bytes are NOT echoed (security re-audit #1564).
func (v *Verifier) checkDKIM(ctx context.Context, domain string, selectors []string, r *Result) bool {
	if len(selectors) == 0 {
		r.Failures = append(r.Failures, "DKIM: no selectors declared")
		return false
	}
	allOK := true
	for _, sel := range selectors {
		if !validDKIMSelector(sel) {
			// Do NOT echo the raw selector — it may contain injection chars.
			r.Failures = append(r.Failures,
				"DKIM: selector rejected: invalid characters or length (DNS label must be <= 63 chars, [a-zA-Z0-9.-] only, no empty labels)")
			allOK = false
			continue
		}
		name := sel + "._domainkey." + domain
		records, err := v.resolver.LookupTXT(ctx, name)
		if err != nil {
			r.Failures = append(r.Failures, "DKIM: no record for selector "+sel)
			allOK = false
			continue
		}
		if len(records) != 1 {
			r.Failures = append(r.Failures, "DKIM: selector "+sel+" requires exactly one TXT record")
			allOK = false
		} else if _, err := ParseDKIMRecord(records[0]); err != nil {
			r.Failures = append(r.Failures, "DKIM: selector "+sel+": "+err.Error())
			allOK = false
		}
	}
	return allOK
}

// checkDMARC discovers the applicable policy with RFC 9989's bounded tree
// walk. An explicit author-domain record wins; otherwise the organizational
// domain (or PSD fallback) supplies sp, falling back to p. SPF or MX provides
// positive existence evidence for an enrolled sending domain when np differs.
func (v *Verifier) checkDMARC(ctx context.Context, domain string, r *Result) bool {
	labels := strings.Split(domain, ".")
	var chosen map[string]string
	var chosenName string
	for i := 0; i < len(labels); {
		name := "_dmarc." + strings.Join(labels[i:], ".")
		records, err := v.resolver.LookupTXT(ctx, name)
		if err != nil {
			var de *net.DNSError
			if !errors.As(err, &de) || !de.IsNotFound {
				r.Failures = append(r.Failures, "DMARC: DNS lookup failed at "+name)
				return false
			}
		} else {
			var candidates []string
			for _, txt := range records {
				first := strings.TrimSpace(strings.SplitN(txt, ";", 2)[0])
				k, value, ok := strings.Cut(first, "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "v") && strings.TrimSpace(value) == "DMARC1" {
					candidates = append(candidates, txt)
				}
			}
			if len(candidates) == 1 {
				tags, err := parseDMARCTags(candidates[0])
				if err == nil {
					// An own record always wins. At a PSD, keep only the immediate
					// child's policy; records deeper in the tree are not org policies.
					if i == 0 {
						chosen = tags
						chosenName = name
						break
					}
					if tags["psd"] == "y" {
						child := "_dmarc." + strings.Join(labels[i-1:], ".")
						if chosenName != child {
							chosen = tags
							chosenName = name
						}
						break
					}
					chosen = tags
					chosenName = name
					if tags["psd"] == "n" {
						break
					}
				}
			}
		}
		i++
		if i == 1 && len(labels) > 8 {
			i = len(labels) - 7
		}
	}
	if chosen == nil {
		r.Failures = append(r.Failures, "DMARC: no unique policy found for "+domain)
		return false
	}
	policy := chosen["p"]
	validPolicy := func(p string) bool { return p == "none" || p == "quarantine" || p == "reject" }
	if !validPolicy(policy) {
		r.Failures = append(r.Failures, "DMARC: invalid or missing p policy at "+chosenName)
		return false
	}
	for _, tag := range []string{"sp", "np"} {
		if p, ok := chosen[tag]; ok && !validPolicy(p) {
			r.Failures = append(r.Failures, "DMARC: invalid "+tag+" policy at "+chosenName)
			return false
		}
	}
	if chosenName != "_dmarc."+domain {
		if sp, ok := chosen["sp"]; ok {
			policy = sp
		}
		if np, ok := chosen["np"]; ok && np != policy && !r.SPF && !r.MX {
			r.Failures = append(r.Failures, "DMARC: domain existence is unconfirmed for np policy")
			return false
		}
	}
	if chosen["t"] == "y" {
		if policy == "reject" {
			policy = "quarantine"
		} else {
			policy = "none"
		}
	}
	if policy != "quarantine" && policy != "reject" {
		r.Failures = append(r.Failures, fmt.Sprintf("DMARC: policy at %s is %s (must be quarantine or reject)", chosenName, policy))
		return false
	}
	return true
}

// DMARC ABNF tokens are case insensitive except for the version value.
func parseDMARCTags(record string) (map[string]string, error) {
	raw, err := parseTags(record)
	if err != nil {
		return nil, err
	}
	tags := make(map[string]string, len(raw))
	for name, value := range raw {
		name = strings.ToLower(name)
		if _, exists := tags[name]; exists {
			return nil, errors.New("duplicate DMARC tag")
		}
		switch name {
		case "p", "sp", "np", "t", "psd":
			value = strings.ToLower(value)
		}
		tags[name] = value
	}
	return tags, nil
}
