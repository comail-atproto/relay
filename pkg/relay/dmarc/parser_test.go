// SPDX-License-Identifier: AGPL-3.0-or-later

package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// googleReportXML is a realistic-shaped Google aggregate report. The XML
// schema matches RFC 7489 Appendix C verbatim. All identifiers are
// synthesized — no real recipient data is embedded.
const googleReportXML = `<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>Google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <extra_contact_info>https://support.google.com/a/answer/2466580</extra_contact_info>
    <report_id>example-report-12345</report_id>
    <date_range>
      <begin>1700000000</begin>
      <end>1700086400</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>Example.com</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>none</p>
    <sp>none</sp>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>203.0.113.10</source_ip>
      <count>5</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.com</header_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>example.com</domain>
        <selector>s1</selector>
        <result>pass</result>
      </dkim>
      <spf>
        <domain>example.com</domain>
        <scope>mfrom</scope>
        <result>pass</result>
      </spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>198.51.100.7</source_ip>
      <count>2</count>
      <policy_evaluated>
        <disposition>quarantine</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
        <reason>
          <type>forwarded</type>
          <comment>forwarded by example list</comment>
        </reason>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.com</header_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>example.com</domain>
        <selector>s1</selector>
        <result>fail</result>
      </dkim>
      <spf>
        <domain>example.com</domain>
        <scope>mfrom</scope>
        <result>fail</result>
      </spf>
    </auth_results>
  </record>
</feedback>
`

// microsoftReportXML mirrors the Microsoft-emitted shape: every element
// carries a default namespace declaration on the root and the elements
// themselves are namespace-qualified via a prefix. encoding/xml matches on
// local name when the struct field's xml tag has no namespace component,
// so this should decode the same as the Google form.
const microsoftReportXML = `<?xml version="1.0" encoding="utf-8"?>
<feedback xmlns="http://dmarc.org/dmarc-xml/0.1">
  <report_metadata>
    <org_name>Outlook.com</org_name>
    <email>dmarcreport@microsoft.com</email>
    <report_id>ms-report-99</report_id>
    <date_range><begin>1700000000</begin><end>1700086400</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>example.com</domain>
    <p>reject</p>
  </policy_published>
  <record>
    <row>
      <source_ip>2001:db8::1</source_ip>
      <count>1</count>
      <policy_evaluated>
        <disposition>reject</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results>
      <dkim><domain>example.com</domain><result>fail</result></dkim>
      <spf><domain>example.com</domain><result>fail</result></spf>
    </auth_results>
  </record>
</feedback>
`

// emptyRecordsReportXML is valid: a reporter may emit a report covering a
// window with zero observed messages. We must accept it.
const emptyRecordsReportXML = `<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>yahoo.com</org_name>
    <email>dmarchelp@yahoo.com</email>
    <report_id>y-12345</report_id>
    <date_range><begin>1700000000</begin><end>1700086400</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>example.com</domain>
    <p>none</p>
  </policy_published>
</feedback>
`

// missingOrgNameXML is invalid: org_name is required by RFC 7489 §C.2 and
// without it we can't dedupe or attribute the report.
const missingOrgNameXML = `<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <email>x@y</email>
    <report_id>r1</report_id>
    <date_range><begin>1</begin><end>2</end></date_range>
  </report_metadata>
  <policy_published><domain>example.com</domain></policy_published>
</feedback>
`

func TestParse_GoogleXML(t *testing.T) {
	r, err := Parse([]byte(googleReportXML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.ReportMetadata.OrgName != "google.com" {
		t.Errorf("org_name = %q, want google.com (lowercased)", r.ReportMetadata.OrgName)
	}
	if r.ReportMetadata.ReportID != "example-report-12345" {
		t.Errorf("report_id = %q", r.ReportMetadata.ReportID)
	}
	if r.ReportMetadata.DateRange.Begin != 1700000000 {
		t.Errorf("begin = %d", r.ReportMetadata.DateRange.Begin)
	}
	if r.ReportMetadata.DateRange.End != 1700086400 {
		t.Errorf("end = %d", r.ReportMetadata.DateRange.End)
	}
	if r.PolicyPublished.Domain != "example.com" {
		t.Errorf("policy domain = %q (want lowercased)", r.PolicyPublished.Domain)
	}
	if r.PolicyPublished.Pct != 100 {
		t.Errorf("pct = %d", r.PolicyPublished.Pct)
	}
	if len(r.Records) != 2 {
		t.Fatalf("records = %d, want 2", len(r.Records))
	}
	if r.Records[0].Row.SourceIP != "203.0.113.10" {
		t.Errorf("record[0] source_ip = %q", r.Records[0].Row.SourceIP)
	}
	if r.Records[0].Row.Count != 5 {
		t.Errorf("record[0] count = %d", r.Records[0].Row.Count)
	}
	if r.Records[0].Row.PolicyEvaluated.Disposition != "none" {
		t.Errorf("record[0] disposition = %q", r.Records[0].Row.PolicyEvaluated.Disposition)
	}
	if r.Records[1].Row.PolicyEvaluated.Disposition != "quarantine" {
		t.Errorf("record[1] disposition = %q", r.Records[1].Row.PolicyEvaluated.Disposition)
	}
	if r.Records[1].Row.PolicyEvaluated.ReasonType != "forwarded" {
		t.Errorf("record[1] reason type = %q", r.Records[1].Row.PolicyEvaluated.ReasonType)
	}
	if len(r.Records[0].AuthResults.DKIM) != 1 || r.Records[0].AuthResults.DKIM[0].Result != "pass" {
		t.Errorf("record[0] dkim auth = %+v", r.Records[0].AuthResults.DKIM)
	}
}

func TestParse_MicrosoftNamespaced(t *testing.T) {
	r, err := Parse([]byte(microsoftReportXML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.ReportMetadata.OrgName != "outlook.com" {
		t.Errorf("org_name = %q", r.ReportMetadata.OrgName)
	}
	if r.PolicyPublished.P != "reject" {
		t.Errorf("policy p = %q", r.PolicyPublished.P)
	}
	if len(r.Records) != 1 {
		t.Fatalf("records = %d, want 1", len(r.Records))
	}
	if r.Records[0].Row.SourceIP != "2001:db8::1" {
		t.Errorf("source_ip = %q", r.Records[0].Row.SourceIP)
	}
	// Pct missing in this fixture must default to 100.
	if r.PolicyPublished.Pct != 100 {
		t.Errorf("pct = %d, want default 100", r.PolicyPublished.Pct)
	}
}

func TestParse_GzippedXML(t *testing.T) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write([]byte(googleReportXML)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	r, err := Parse(buf.Bytes())
	if err != nil {
		t.Fatalf("parse gzip: %v", err)
	}
	if r.ReportMetadata.OrgName != "google.com" {
		t.Errorf("org_name = %q", r.ReportMetadata.OrgName)
	}
	if len(r.Records) != 2 {
		t.Errorf("records = %d, want 2", len(r.Records))
	}
}

// buildZip returns a zip archive containing the named files. Used to
// synthesize fixtures inline so we don't have to check in binary blobs.
func buildZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestParse_ZippedXML(t *testing.T) {
	z := buildZip(t, map[string]string{
		"google.com!example.com!1700000000!1700086400.xml": googleReportXML,
	})
	r, err := Parse(z)
	if err != nil {
		t.Fatalf("parse zip: %v", err)
	}
	if r.ReportMetadata.OrgName != "google.com" {
		t.Errorf("org_name = %q", r.ReportMetadata.OrgName)
	}
}

func TestParse_ZipPicksXMLOverTxt(t *testing.T) {
	z := buildZip(t, map[string]string{
		"readme.txt": "ignore me",
		"report.xml": googleReportXML,
	})
	r, err := Parse(z)
	if err != nil {
		t.Fatalf("parse mixed zip: %v", err)
	}
	if r.ReportMetadata.ReportID != "example-report-12345" {
		t.Errorf("report_id = %q", r.ReportMetadata.ReportID)
	}
}

func TestParse_MultipartEmailWrappedZip(t *testing.T) {
	z := buildZip(t, map[string]string{"report.xml": googleReportXML})
	b64 := base64.StdEncoding.EncodeToString(z)

	msg := "From: noreply-dmarc-support@google.com\r\n" +
		"To: dmarc-rua@example.com\r\n" +
		"Subject: Report Domain: example.com Submitter: google.com\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"BOUNDARY\"\r\n" +
		"\r\n" +
		"--BOUNDARY\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"This is a DMARC report.\r\n" +
		"\r\n" +
		"--BOUNDARY\r\n" +
		"Content-Type: application/zip\r\n" +
		"Content-Disposition: attachment; filename=\"google.com!example.com!1700000000!1700086400.zip\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"\r\n" +
		wrap76(b64) + "\r\n" +
		"--BOUNDARY--\r\n"

	r, err := Parse([]byte(msg))
	if err != nil {
		t.Fatalf("parse email-wrapped: %v", err)
	}
	if r.ReportMetadata.OrgName != "google.com" {
		t.Errorf("org_name = %q", r.ReportMetadata.OrgName)
	}
	if len(r.Records) != 2 {
		t.Errorf("records = %d, want 2", len(r.Records))
	}
}

// wrap76 wraps a base64 string at 76 columns with CRLF, matching the MIME
// canonical form. encoding/base64 has no built-in line wrapper; we do it by
// hand so the test fixture matches real on-wire shape.
func wrap76(s string) string {
	const w = 76
	var out strings.Builder
	for i := 0; i < len(s); i += w {
		end := i + w
		if end > len(s) {
			end = len(s)
		}
		out.WriteString(s[i:end])
		if end < len(s) {
			out.WriteString("\r\n")
		}
	}
	return out.String()
}

func TestParse_TruncatedZip(t *testing.T) {
	z := buildZip(t, map[string]string{"report.xml": googleReportXML})
	// Lop off the central directory: zip needs the trailing EOCD record
	// to be readable, so truncating mid-stream produces an opener error.
	trunc := z[:len(z)/2]
	_, err := Parse(trunc)
	if err == nil {
		t.Fatal("expected error for truncated zip")
	}
	// We accept either ErrUnknownFormat (zip header didn't validate) or
	// ErrMalformed (zip opened but inner entry failed); both signal "do
	// not trust this report".
	if !errors.Is(err, ErrUnknownFormat) && !errors.Is(err, ErrMalformed) {
		t.Errorf("err = %v, want ErrUnknownFormat or ErrMalformed", err)
	}
}

func TestParse_CorruptXML(t *testing.T) {
	_, err := Parse([]byte("<feedback><report_metadata><org_name>x</org"))
	if err == nil {
		t.Fatal("expected error for truncated XML")
	}
	if !errors.Is(err, ErrMalformed) {
		t.Errorf("err = %v, want ErrMalformed", err)
	}
}

func TestParse_TooLargeDecompressed(t *testing.T) {
	// A gzip of 6MB of zeros decompresses well above MaxDMARCReportSize.
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	chunk := bytes.Repeat([]byte{'a'}, 1024)
	for i := 0; i < 6*1024; i++ { // 6 MB total
		if _, err := gw.Write(chunk); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	_, err := Parse(buf.Bytes())
	if !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestParse_ZipBomb(t *testing.T) {
	// Build a small zip that contains a large file. archive/zip's stored
	// 'flate' compression nukes long runs of identical bytes — a few KB
	// in, several MB out — which is the classic zip-bomb shape.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("bomb.xml")
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	// Write 50 MB of zeros — compresses to a handful of KB.
	chunk := bytes.Repeat([]byte{0}, 1024)
	for i := 0; i < 50*1024; i++ {
		if _, err := w.Write(chunk); err != nil {
			t.Fatalf("zip write: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if len(buf.Bytes()) > 1024*1024 {
		t.Logf("zip-bomb compressed size %d unexpectedly large; test may be ineffective", len(buf.Bytes()))
	}

	_, err = Parse(buf.Bytes())
	if !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestParse_EmptyRecords(t *testing.T) {
	r, err := Parse([]byte(emptyRecordsReportXML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.ReportMetadata.OrgName != "yahoo.com" {
		t.Errorf("org_name = %q", r.ReportMetadata.OrgName)
	}
	if len(r.Records) != 0 {
		t.Errorf("records = %d, want 0", len(r.Records))
	}
}

func TestParse_MissingOrgName(t *testing.T) {
	_, err := Parse([]byte(missingOrgNameXML))
	if !errors.Is(err, ErrMalformed) {
		t.Errorf("err = %v, want ErrMalformed", err)
	}
}

func TestParse_BOMPrefix(t *testing.T) {
	bom := append([]byte{0xEF, 0xBB, 0xBF}, []byte(googleReportXML)...)
	r, err := Parse(bom)
	if err != nil {
		t.Fatalf("parse with BOM: %v", err)
	}
	if r.ReportMetadata.OrgName != "google.com" {
		t.Errorf("org_name = %q", r.ReportMetadata.OrgName)
	}
}

func TestParse_CRLFLineEndings(t *testing.T) {
	// Reporters that hand-compose XML sometimes use Windows line endings.
	// encoding/xml accepts both — verify we don't regress.
	crlf := strings.ReplaceAll(googleReportXML, "\n", "\r\n")
	r, err := Parse([]byte(crlf))
	if err != nil {
		t.Fatalf("parse CRLF: %v", err)
	}
	if len(r.Records) != 2 {
		t.Errorf("records = %d", len(r.Records))
	}
}

func TestParse_UnknownFormat(t *testing.T) {
	// Bytes that are neither archive, XML, nor RFC 5322 must be rejected
	// with ErrUnknownFormat so the caller can route the inbound message
	// elsewhere (bounce/reply pipeline) rather than treat the failure as
	// a corrupt report.
	_, err := Parse([]byte{0x00, 0x01, 0x02, 0x03, 0x04})
	if !errors.Is(err, ErrUnknownFormat) {
		t.Errorf("err = %v, want ErrUnknownFormat", err)
	}
}
