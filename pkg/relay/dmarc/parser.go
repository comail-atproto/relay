// SPDX-License-Identifier: AGPL-3.0-or-later

package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
)

// MaxDMARCReportSize caps the size of a decompressed aggregate report.
//
// Aggregate reports we've observed in the wild top out around 50–200 KB for
// large sending domains; 5 MB is two orders of magnitude over that. The cap
// matters because the parser feeds attacker-controlled archive (zip/gzip)
// streams through a decompressor: a "zip bomb" — a small archive whose
// contents inflate to gigabytes — would otherwise let any remote SMTP peer
// crash the relay by allocating until OOM. Every decompression step is
// wrapped in an io.LimitReader bounded by this constant.
const MaxDMARCReportSize = 5 * 1024 * 1024

// Errors surfaced by Parse. Callers distinguish "not a DMARC report" (route
// it elsewhere) from "looks like one but is corrupt" (log and drop) from
// "too big — possibly hostile" (log loudly + alert).
var (
	// ErrUnknownFormat means the bytes are not a recognized DMARC container:
	// not zip/gzip/xml, and not an RFC 5322 message carrying one as an
	// attachment.
	ErrUnknownFormat = errors.New("dmarc: unknown report format")

	// ErrTooLarge means a decompression step produced more than
	// MaxDMARCReportSize bytes. Either a legitimately enormous report (rare,
	// likely a bug at the reporter) or a zip-bomb DoS.
	ErrTooLarge = errors.New("dmarc: report exceeds maximum decompressed size")

	// ErrMalformed means the XML failed to parse, or a required field is
	// missing (org_name, report_id, policy_published/domain).
	ErrMalformed = errors.New("dmarc: malformed report")
)

// Parse reads the bytes of a DMARC aggregate report and returns the parsed
// document. Input may be:
//
//   - raw XML (optionally with a UTF-8 BOM)
//   - application/gzip (RFC 1952)
//   - application/zip with a single .xml entry
//   - RFC 5322 message carrying any of the above as an attachment
//
// Errors are one of ErrUnknownFormat, ErrTooLarge, or ErrMalformed (wrapped
// so errors.Is works), plus any underlying I/O error.
func Parse(data []byte) (*AggregateReport, error) {
	return parseDepth(data, 0)
}

// parseDepth implements Parse with a bounded recursion budget so a malicious
// message can't nest containers indefinitely (e.g. a multipart inside a
// multipart inside a multipart). We allow up to 4 levels of unwrap — more
// than any real report needs.
func parseDepth(data []byte, depth int) (*AggregateReport, error) {
	if depth > 4 {
		return nil, ErrUnknownFormat
	}
	data = stripUTF8BOM(data)
	switch {
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0x50, 0x4b, 0x03, 0x04}):
		return parseZip(data)
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		return parseGzip(data)
	case looksLikeXML(data):
		return parseXML(bytes.NewReader(data))
	case looksLikeRFC5322(data):
		return parseRFC5322(data, depth)
	default:
		return nil, ErrUnknownFormat
	}
}

// stripUTF8BOM removes a leading 0xEF 0xBB 0xBF if present. Some reporters
// (notably Microsoft) prepend a BOM to the XML payload; encoding/xml then
// refuses to start because the BOM isn't part of the prolog.
func stripUTF8BOM(data []byte) []byte {
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return data[3:]
	}
	return data
}

// looksLikeXML returns true if the leading non-whitespace bytes look like an
// XML document (start with '<'). This is intentionally cheap — the decoder
// will reject anything that isn't actually XML on the next step.
func looksLikeXML(data []byte) bool {
	for _, b := range data {
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		return b == '<'
	}
	return false
}

// looksLikeRFC5322 heuristically detects whether the bytes are an RFC 5322
// message (i.e. SMTP-on-the-wire shape with header lines) rather than a bare
// archive or XML. We require an ASCII header-name-looking prefix followed by
// a colon on the first line: this rejects archives (binary leading bytes)
// and XML (starts with '<') while accepting any real mail message.
func looksLikeRFC5322(data []byte) bool {
	// Scan up to the first newline or 200 bytes, whichever comes first.
	limit := len(data)
	if limit > 200 {
		limit = 200
	}
	colon := -1
	for i := 0; i < limit; i++ {
		b := data[i]
		if b == '\n' || b == '\r' {
			break
		}
		if b == ':' {
			colon = i
			break
		}
		// RFC 5322 field-name = 1*ftext, ftext = %d33-57 / %d59-126
		// (printable ASCII except colon). Anything outside that range
		// before a colon means this isn't a header line.
		if b < 33 || b > 126 {
			return false
		}
	}
	return colon > 0
}

// parseZip extracts the first .xml entry from a zip archive and parses it.
// Per-entry uncompressed size is capped at MaxDMARCReportSize via
// io.LimitReader; if a zip entry's declared uncompressed size already exceeds
// the cap, we reject without decompressing at all.
func parseZip(data []byte) (*AggregateReport, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("%w: zip open: %v", ErrUnknownFormat, err)
	}
	for _, entry := range zr.File {
		if !strings.HasSuffix(strings.ToLower(entry.Name), ".xml") {
			continue
		}
		// Reject on declared size before decompressing. UncompressedSize64
		// of 0xFFFFFFFFFFFFFFFF means "unknown" (ZIP64 placeholder) — in
		// that case we still wrap the reader in a LimitReader below.
		if entry.UncompressedSize64 != 0xFFFFFFFFFFFFFFFF && entry.UncompressedSize64 > MaxDMARCReportSize {
			return nil, ErrTooLarge
		}
		f, err := entry.Open()
		if err != nil {
			return nil, fmt.Errorf("%w: zip entry open: %v", ErrMalformed, err)
		}
		body, err := readCapped(f)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return parseXML(bytes.NewReader(stripUTF8BOM(body)))
	}
	return nil, fmt.Errorf("%w: no .xml entry in zip", ErrMalformed)
}

// parseGzip decompresses a gzip stream into an in-memory buffer capped at
// MaxDMARCReportSize and parses the result as XML.
func parseGzip(data []byte) (*AggregateReport, error) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: gzip open: %v", ErrUnknownFormat, err)
	}
	defer gr.Close()
	body, err := readCapped(gr)
	if err != nil {
		return nil, err
	}
	return parseXML(bytes.NewReader(stripUTF8BOM(body)))
}

// readCapped reads from r enforcing MaxDMARCReportSize. We read one extra
// byte; if the reader produced it, the body exceeded the cap and we return
// ErrTooLarge. This is the load-bearing defense against zip bombs.
func readCapped(r io.Reader) ([]byte, error) {
	buf, err := io.ReadAll(io.LimitReader(r, MaxDMARCReportSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read: %v", ErrMalformed, err)
	}
	if len(buf) > MaxDMARCReportSize {
		return nil, ErrTooLarge
	}
	return buf, nil
}

// parseXML decodes the XML body into an AggregateReport. We configure the
// decoder to be lenient with namespaces (Microsoft prefixes every element)
// and to use only the local name for matching — which is what encoding/xml
// does by default once you tell it which name to look for. Strict=false
// tolerates unescaped ampersands and similar minor non-compliance.
func parseXML(r io.Reader) (*AggregateReport, error) {
	d := xml.NewDecoder(r)
	d.Strict = false
	// CharsetReader is intentionally nil: the only encodings we see in DMARC
	// reports are UTF-8 (the spec default) and ASCII, both handled natively.
	// Microsoft's namespace-prefixed elements decode correctly because
	// encoding/xml matches local names regardless of prefix when the
	// struct field's xml tag has no namespace component.
	var out AggregateReport
	if err := d.Decode(&out); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}

	// Validate required fields per RFC 7489 §C.2: org_name, report_id, and
	// the policy_published/domain are mandatory.
	if strings.TrimSpace(out.ReportMetadata.OrgName) == "" {
		return nil, fmt.Errorf("%w: missing org_name", ErrMalformed)
	}
	if strings.TrimSpace(out.ReportMetadata.ReportID) == "" {
		return nil, fmt.Errorf("%w: missing report_id", ErrMalformed)
	}
	if strings.TrimSpace(out.PolicyPublished.Domain) == "" {
		return nil, fmt.Errorf("%w: missing policy_published/domain", ErrMalformed)
	}

	normalize(&out)
	return &out, nil
}

// normalize lowercases identifying strings and applies the default Pct=100
// when the published policy didn't set one (RFC 7489 §6.3: pct defaults to
// 100 if absent). Doing it here means downstream code doesn't have to think
// about uppercase domains or missing pct values.
func normalize(r *AggregateReport) {
	r.ReportMetadata.OrgName = strings.ToLower(strings.TrimSpace(r.ReportMetadata.OrgName))
	r.ReportMetadata.Email = strings.ToLower(strings.TrimSpace(r.ReportMetadata.Email))
	r.PolicyPublished.Domain = strings.ToLower(strings.TrimSpace(r.PolicyPublished.Domain))
	if r.PolicyPublished.Pct == 0 {
		r.PolicyPublished.Pct = 100
	}
	for i := range r.Records {
		rec := &r.Records[i]
		rec.Identifiers.HeaderFrom = strings.ToLower(strings.TrimSpace(rec.Identifiers.HeaderFrom))
		rec.Identifiers.EnvelopeFrom = strings.ToLower(strings.TrimSpace(rec.Identifiers.EnvelopeFrom))
		rec.Identifiers.EnvelopeTo = strings.ToLower(strings.TrimSpace(rec.Identifiers.EnvelopeTo))
		for j := range rec.AuthResults.DKIM {
			rec.AuthResults.DKIM[j].Domain = strings.ToLower(strings.TrimSpace(rec.AuthResults.DKIM[j].Domain))
		}
		for j := range rec.AuthResults.SPF {
			rec.AuthResults.SPF[j].Domain = strings.ToLower(strings.TrimSpace(rec.AuthResults.SPF[j].Domain))
		}
	}
}

// parseRFC5322 walks an email message looking for the first attachment whose
// content-type or filename identifies it as a DMARC aggregate report
// (application/zip, application/gzip, application/xml, or a filename ending
// in .xml.gz / .xml.zip / .xml). The attachment body is then recursed back
// into parseDepth.
func parseRFC5322(data []byte, depth int) (*AggregateReport, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: rfc5322 read: %v", ErrUnknownFormat, err)
	}
	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		return nil, fmt.Errorf("%w: content-type: %v", ErrUnknownFormat, err)
	}

	// Single-part message: the body itself is the report. Decode any
	// content-transfer-encoding (typically base64 for binary attachments).
	if !strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
		body, err := decodeBody(msg.Body, msg.Header.Get("Content-Transfer-Encoding"))
		if err != nil {
			return nil, err
		}
		return parseDepth(body, depth+1)
	}

	boundary := params["boundary"]
	if boundary == "" {
		return nil, fmt.Errorf("%w: missing multipart boundary", ErrUnknownFormat)
	}

	mr := multipart.NewReader(msg.Body, boundary)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: multipart: %v", ErrUnknownFormat, err)
		}
		if !partIsDMARCAttachment(part) {
			_ = part.Close()
			continue
		}
		body, err := decodeBody(part, part.Header.Get("Content-Transfer-Encoding"))
		_ = part.Close()
		if err != nil {
			return nil, err
		}
		return parseDepth(body, depth+1)
	}
	return nil, fmt.Errorf("%w: no DMARC attachment found in message", ErrUnknownFormat)
}

// partIsDMARCAttachment returns true if a multipart part looks like it
// carries a DMARC report — either by content-type (application/zip,
// application/gzip, application/x-gzip, application/xml, text/xml) or by
// filename extension (.xml, .xml.gz, .xml.zip, .zip, .gz).
//
// Gmail and Microsoft set Content-Type correctly; smaller reporters
// sometimes ship application/octet-stream and only the filename gives it
// away.
func partIsDMARCAttachment(part *multipart.Part) bool {
	ct := part.Header.Get("Content-Type")
	if mediaType, _, err := mime.ParseMediaType(ct); err == nil {
		switch strings.ToLower(mediaType) {
		case "application/zip", "application/x-zip", "application/x-zip-compressed":
			return true
		case "application/gzip", "application/x-gzip":
			return true
		case "application/xml", "text/xml":
			return true
		}
	}
	// Fall back to filename inspection. multipart.Part exposes FileName()
	// which already parses Content-Disposition for us.
	if name := strings.ToLower(part.FileName()); name != "" {
		switch {
		case strings.HasSuffix(name, ".xml.gz"),
			strings.HasSuffix(name, ".xml.zip"),
			strings.HasSuffix(name, ".zip"),
			strings.HasSuffix(name, ".gz"),
			strings.HasSuffix(name, ".xml"):
			return true
		}
	}
	return false
}

// decodeBody reads a MIME body, applying base64 / quoted-printable decoding
// only when the part headers indicate it. (mime/multipart's NextPart already
// strips quoted-printable when CTE says so, but does NOT decode base64 — we
// have to do that ourselves.)
//
// The read is capped at MaxDMARCReportSize+1 so an enormous attachment
// can't OOM the relay before we get to the decompression check.
func decodeBody(r io.Reader, cte string) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxDMARCReportSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read part: %v", ErrMalformed, err)
	}
	if len(body) > MaxDMARCReportSize {
		return nil, ErrTooLarge
	}
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		decoded, err := decodeBase64Tolerant(body)
		if err != nil {
			return nil, fmt.Errorf("%w: base64 decode: %v", ErrMalformed, err)
		}
		return decoded, nil
	default:
		// 7bit / 8bit / binary / quoted-printable already handled by the
		// multipart reader (the latter is decoded transparently).
		return body, nil
	}
}

// decodeBase64Tolerant decodes base64 while ignoring whitespace and line
// breaks. MIME base64 wraps lines at 76 chars per RFC 2045; the stdlib's
// base64.StdEncoding chokes on the embedded newlines unless we strip them
// first.
func decodeBase64Tolerant(body []byte) ([]byte, error) {
	// Strip whitespace in-place by copying non-whitespace bytes forward.
	clean := make([]byte, 0, len(body))
	for _, b := range body {
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		}
		clean = append(clean, b)
	}
	// StdEncoding is strict about padding; RawStdEncoding tolerates absence.
	// Real MIME mail is always padded, but a malformed last group with no
	// padding shouldn't trip us — try strict first, then fall back.
	if dec, err := base64.StdEncoding.DecodeString(string(clean)); err == nil {
		return dec, nil
	}
	return base64.RawStdEncoding.DecodeString(string(clean))
}
