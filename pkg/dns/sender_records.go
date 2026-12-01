// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"fmt"
	"strings"
)

// SenderRecords returns SPF, DMARC, dual DKIM and optional domain-control records.
// Records with missing inputs are omitted. The function never emits _atmos-control.
func SenderRecords(spec SenderRecordSpec) []Record {
	const ttl = 600
	var out []Record
	if spec.RelayIP != "" {
		out = append(out, Record{
			Name:       "@",
			RecordType: "TXT",
			Value:      fmt.Sprintf("v=spf1 ip4:%s -all", spec.RelayIP),
			TTL:        ttl,
		})
	}
	if rua := dmarcRUATag(spec.DMARCReportingMailbox); rua != "" {
		out = append(out, Record{
			Name:       "_dmarc",
			RecordType: "TXT",
			Value:      "v=DMARC1; p=reject; adkim=r; aspf=r; " + rua,
			TTL:        ttl,
		})
	}
	if spec.DKIMSelector != "" && spec.DKIMRSARecord != "" {
		out = append(out, Record{
			Name:       spec.DKIMSelector + "r._domainkey",
			RecordType: "TXT",
			Value:      spec.DKIMRSARecord,
			TTL:        ttl,
		})
	}
	if spec.DKIMSelector != "" && spec.DKIMEdRecord != "" {
		out = append(out, Record{
			Name:       spec.DKIMSelector + "e._domainkey",
			RecordType: "TXT",
			Value:      spec.DKIMEdRecord,
			TTL:        ttl,
		})
	}
	if spec.DID != "" && !spec.HandleMatchesDomain {
		// Handle authority already proves control when the handle is the domain.
		out = append(out, Record{
			Name:       "_atproto",
			RecordType: "TXT",
			Value:      fmt.Sprintf("did=%s", spec.DID),
			TTL:        ttl,
		})
	}
	return out
}

// dmarcRUATag renders the rua= tag for the _dmarc TXT record. mailboxes
// is a comma-separated list of bare addresses (e.g.
// "alice@example.com,postmaster@atmos.email"); each becomes its own
// mailto: URI per RFC 7489, which permits multiple comma-separated rua
// targets. Returns "" when no non-empty mailbox is present so the caller
// omits the row entirely (an empty rua= breaks receiver parsers). A
// single mailbox renders identically to the pre-multi-recipient form, so
// existing single-recipient bundles are byte-for-byte unchanged.
func dmarcRUATag(mailboxes string) string {
	uris := make([]string, 0, 2)
	for _, m := range strings.Split(mailboxes, ",") {
		if m = strings.TrimSpace(m); m != "" {
			uris = append(uris, "mailto:"+m)
		}
	}
	if len(uris) == 0 {
		return ""
	}
	return "rua=" + strings.Join(uris, ",")
}

// SenderRecordSpec contains the public values needed to configure sender DNS.
type SenderRecordSpec struct {
	DID                   string
	RelayIP               string
	DMARCReportingMailbox string
	DKIMSelector          string // base selector; r/e suffixes added inside
	DKIMRSARecord         string
	DKIMEdRecord          string
	// HandleMatchesDomain omits the redundant _atproto proof.
	HandleMatchesDomain bool
}
