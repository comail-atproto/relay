// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/dns"
)

// ListDNSRecords reads at.marque.dns/<domain> and returns the record set,
// CID and presence flag. Expected absence returns false with no error.
// Resolution, transport, status and decode failures return an error; a
// writer must stop rather than treat those failures as permission to create
// a replacement record.
// A domain-field mismatch wraps ErrDNSRecordDomainMismatch; writers must
// not treat the mismatched record as absent.
func (c *Client) ListDNSRecords(ctx context.Context, did, pdsHost, domain string) (*DNSRecordSet, string, bool, error) {
	did = strings.TrimSpace(did)
	domain = strings.TrimSpace(domain)
	pdsHost = strings.TrimRight(strings.TrimSpace(pdsHost), "/")
	if did == "" || domain == "" {
		return nil, "", false, fmt.Errorf("marque: did and domain are required")
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	if pdsHost == "" {
		host, err := c.ResolvePDS(ctx, did)
		if err != nil {
			log.Printf("marque.list_dns.resolve_pds_failed: did=%s domain=%s err=%v", did, domain, err)
			return nil, "", false, fmt.Errorf("marque: resolve PDS: %w", err)
		}
		pdsHost = host
	}

	raw, cid, ok, gerr := c.getRecordWithCID(ctx, pdsHost, did, "at.marque.dns", domain)
	if gerr != nil {
		return nil, "", false, fmt.Errorf("marque: read at.marque.dns: %w", gerr)
	}
	if !ok {
		return nil, "", false, nil
	}

	var set DNSRecordSet
	if err := json.Unmarshal(raw, &set); err != nil {
		// A present but unreadable record must not be replaced as if absent.
		log.Printf("marque.list_dns.parse_failed: did=%s domain=%s err=%v", did, domain, err)
		return nil, "", false, fmt.Errorf("marque: parse at.marque.dns/%s: %w", domain, err)
	}
	// The rkey is chosen by whoever writes the repo, so it proves nothing
	// on its own: a record stored at at.marque.dns/<B> whose domain field
	// names A is not B's record set (the same rule as
	// DetectMarqueDomain). A missing or empty domain field never matches.
	// The record IS present, so this is a read error rather than absence:
	// mapping it to "no record" would let the merge path overwrite it.
	if !dnsRecordNamesDomain(set.Domain, domain) {
		log.Printf("marque.list_dns.domain_mismatch: did=%s domain=%s record_domain=%q", did, domain, truncate([]byte(set.Domain), 200))
		return nil, "", false, fmt.Errorf("%w: at.marque.dns/%s", ErrDNSRecordDomainMismatch, domain)
	}
	return &set, cid, true, nil
}

// ErrDNSRecordDomainMismatch reports an at.marque.dns record whose domain
// field does not name the domain it was fetched for. ListDNSRecords returns
// it as a read error: callers that only display state may treat it as "not
// published", but a writer must not treat it as absent.
var ErrDNSRecordDomainMismatch = errors.New("marque: at.marque.dns record names a different domain; fix the record in Marque")

// dnsRecordNamesDomain reports whether a record's domain field names the
// domain being read. Surrounding space is ignored and DNS names compare
// case-insensitively (RFC 4343). The empty string never matches.
func dnsRecordNamesDomain(recordDomain, domain string) bool {
	recordDomain = strings.TrimSpace(recordDomain)
	domain = strings.TrimSpace(domain)
	return recordDomain != "" && strings.EqualFold(recordDomain, domain)
}

// HasComailDKIM checks for both <selector>r._domainkey and
// <selector>e._domainkey TXT entries with a v=DKIM1 prefix. Names, types
// and the prefix match case-insensitively after trimming. Nil sets and
// empty selectors return false. This checks stored record presence, not
// public DNS or whether the key values match the current signing keys.
func HasComailDKIM(set *DNSRecordSet, dkimSelector string) bool {
	if set == nil {
		return false
	}
	sel := strings.TrimSpace(dkimSelector)
	if sel == "" {
		return false
	}
	wantRSA := strings.ToLower(sel + "r._domainkey")
	wantEd := strings.ToLower(sel + "e._domainkey")
	var rsaSeen, edSeen bool
	for _, r := range set.Records {
		if !strings.EqualFold(strings.TrimSpace(r.RecordType), "TXT") {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(r.Name))
		value := strings.TrimSpace(r.Value)
		if value == "" {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(value), "v=dkim1") {
			continue
		}
		switch name {
		case wantRSA:
			rsaSeen = true
		case wantEd:
			edSeen = true
		}
		if rsaSeen && edSeen {
			return true
		}
	}
	return rsaSeen && edSeen
}

// AtmosphereRecords formats sender DNS for a provider zone.
func AtmosphereRecords(spec AtmosphereRecordSpec) []DNSRecord { return dns.SenderRecords(spec) }

type AtmosphereRecordSpec = dns.SenderRecordSpec

// MergeRecords preserves unrelated RRs and existing sender policies. A shared
// TXT owner is not a unique record: apex verification tokens must coexist with
// SPF. Ambiguous policies abort the complete write so nothing is lost.
func MergeRecords(existing, additions []DNSRecord) ([]DNSRecord, error) {
	out := append([]DNSRecord(nil), existing...)
	for _, addition := range additions {
		var matches []int
		for i, record := range out {
			// Marque flattens apex CNAMEs; its website alias can coexist with
			// apex TXT/MX instructions. Other CNAME owners still conflict.
			if addition.Name != "@" && strings.EqualFold(record.Name, addition.Name) && !strings.EqualFold(record.RecordType, addition.RecordType) && (strings.EqualFold(record.RecordType, "CNAME") || strings.EqualFold(addition.RecordType, "CNAME")) {
				return nil, fmt.Errorf("marque: record at %s conflicts with a CNAME; update DNS manually", addition.Name)
			}
			if dedupeKey(record) != dedupeKey(addition) {
				continue
			}
			if strings.EqualFold(addition.RecordType, "TXT") && addition.Name == "@" && dns.IsSPFRecord(addition.Value) && !dns.IsSPFRecord(record.Value) {
				continue
			}
			matches = append(matches, i)
		}
		isSPF := strings.EqualFold(addition.RecordType, "TXT") && dns.IsSPFRecord(addition.Value)
		if isSPF {
			if _, err := dns.ParseSPFRecord(addition.Value); err != nil {
				return nil, fmt.Errorf("marque: invalid SPF addition: %w", err)
			}
		}
		if len(matches) > 1 {
			return nil, fmt.Errorf("marque: multiple conflicting records at %s; update DNS manually", addition.Name)
		}
		if len(matches) == 0 {
			out = append(out, addition)
			continue
		}
		i := matches[0]
		old := out[i]
		switch {
		case isSPF:
			value, err := dns.MergeSPF(old.Value, addition.Value)
			if err != nil {
				return nil, fmt.Errorf("marque: %w", err)
			}
			out[i].Value = value
		case strings.EqualFold(addition.Name, "_dmarc") && strings.EqualFold(addition.RecordType, "TXT"):
			// Existing policy and reporting destinations belong to the operator.
			// Changing them is a separate DNS decision, not a key-publication side effect.
			continue
		case strings.EqualFold(addition.Name, "_atproto") && old.Value != addition.Value:
			return nil, fmt.Errorf("marque: existing _atproto belongs to another identity; use the domain-control alternative")
		default:
			out[i] = addition
		}
	}
	return out, nil
}
