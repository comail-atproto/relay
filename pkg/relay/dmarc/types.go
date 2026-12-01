// SPDX-License-Identifier: AGPL-3.0-or-later

package dmarc

import "encoding/xml"

// AggregateReport is the parsed contents of one DMARC aggregate (rua) report.
// It mirrors the XML schema in RFC 7489 Appendix C, with a few normalizations
// applied by Parse (lowercased org/domain, defaulted Pct=100 when missing).
//
// XML tags are present on every field so encoding/xml can decode the document
// directly. Element names are matched against the local name only, which
// makes namespace-prefixed variants (Microsoft) decode correctly when the
// decoder is configured with a NameSpace-tolerant CharsetReader.
type AggregateReport struct {
	// AuthenticatedReporter is set only after transport authentication, never from XML.
	AuthenticatedReporter string          `xml:"-"`
	XMLName               xml.Name        `xml:"feedback"`
	ReportMetadata        ReportMetadata  `xml:"report_metadata"`
	PolicyPublished       PolicyPublished `xml:"policy_published"`
	Records               []Record        `xml:"record"`
}

// ReportMetadata is the self-reported <report_metadata> element. Transport
// authentication establishes reporter identity separately.
type ReportMetadata struct {
	OrgName          string    `xml:"org_name"`
	Email            string    `xml:"email"`
	ExtraContactInfo string    `xml:"extra_contact_info"`
	ReportID         string    `xml:"report_id"`
	DateRange        DateRange `xml:"date_range"`
	Errors           []string  `xml:"error"`
}

// DateRange is the report's evaluation window in unix seconds (UTC). The XML
// values are unix epoch integers per RFC 7489 §C.2.
type DateRange struct {
	Begin int64 `xml:"begin"`
	End   int64 `xml:"end"`
}

// PolicyPublished is the DMARC record as the reporter observed it at the time
// of report generation. The values are not authoritative for the sender — the
// sender's live record may have changed — but they're useful for explaining
// why a record was disposed a certain way.
type PolicyPublished struct {
	Domain string `xml:"domain"`
	ADKIM  string `xml:"adkim"`
	ASPF   string `xml:"aspf"`
	P      string `xml:"p"`
	SP     string `xml:"sp"`
	Pct    int    `xml:"pct"`
	Fo     string `xml:"fo"`
}

// Record is one <record> element: a per-source-IP aggregation of message
// counts and authentication outcomes for a single From-domain over the report
// window.
type Record struct {
	Row         Row         `xml:"row"`
	Identifiers Identifiers `xml:"identifiers"`
	AuthResults AuthResults `xml:"auth_results"`
}

// Row is the <row> sub-element of a record: the source IP, count, and the
// disposition the reporter actually applied (policy_evaluated).
type Row struct {
	SourceIP        string          `xml:"source_ip"`
	Count           int             `xml:"count"`
	PolicyEvaluated PolicyEvaluated `xml:"policy_evaluated"`
}

// PolicyEvaluated separates receiver handling from aligned authentication.
// A disposition of none does not establish a DMARC pass: monitoring and local
// overrides can accept failing mail. DKIM/SPF here are the aligned outcomes,
// distinct from the per-domain authentication results in AuthResults.
type PolicyEvaluated struct {
	Disposition   string `xml:"disposition"`
	DKIM          string `xml:"dkim"`
	SPF           string `xml:"spf"`
	ReasonType    string `xml:"reason>type"`
	ReasonComment string `xml:"reason>comment"`
}

// Identifiers captures the From/MAIL FROM/RCPT TO seen by the reporter.
// HeaderFrom is required by the RFC; the other two are optional and frequently
// omitted by Gmail.
type Identifiers struct {
	HeaderFrom   string `xml:"header_from"`
	EnvelopeFrom string `xml:"envelope_from"`
	EnvelopeTo   string `xml:"envelope_to"`
}

// AuthResults is the per-domain authentication outcome — i.e., what
// DKIM/SPF themselves said, before alignment was considered.
type AuthResults struct {
	DKIM []DKIMAuthResult `xml:"dkim"`
	SPF  []SPFAuthResult  `xml:"spf"`
}

// DKIMAuthResult is one DKIM signature's verification outcome. A record can
// list multiple DKIMAuthResult entries if the message had multiple signatures
// (e.g. RSA + Ed25519 dual signing — which atmos.email emits).
type DKIMAuthResult struct {
	Domain      string `xml:"domain"`
	Selector    string `xml:"selector"`
	Result      string `xml:"result"`
	HumanResult string `xml:"human_result"`
}

// SPFAuthResult is one SPF check outcome. Scope is "mfrom" (envelope sender)
// or "helo" — both are reported when the reporter checked both.
type SPFAuthResult struct {
	Domain string `xml:"domain"`
	Scope  string `xml:"scope"`
	Result string `xml:"result"`
}
