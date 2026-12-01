// SPDX-License-Identifier: AGPL-3.0-or-later

// Package dmarc parses DMARC aggregate (rua) reports per RFC 7489 Appendix C.
//
// DMARC aggregate reports are how receivers (Google, Microsoft, Yahoo, Mimecast,
// etc.) tell senders how their mail authenticated against the published DMARC
// policy. A reporter aggregates per-source-IP results over a window (usually
// 24h) and emails a single XML document, normally as a zip or gzip attachment,
// to the rua mailbox listed in the sending domain's DMARC record.
//
// On-wire shape:
//
//   - From: noreply-dmarc-support@google.com    (or equivalent)
//   - To:   dmarc-rua@<sending-domain>
//   - Content-Type: multipart/mixed
//     Part: application/zip        google.com!example.com!1700000000!1700086400.zip
//     -> <one .xml file>: google.com!example.com!1700000000!1700086400.xml
//
// Other providers (notably Microsoft) skip the zip and inline the XML, and a
// minority of them gzip instead of zip. This package's Parse entry point
// auto-detects the container from the leading bytes and walks the structure
// down to the underlying XML.
//
// Provider quirks handled here:
//
//   - Google: alternates zip and gzip; sometimes Content-Type: text/xml
//   - Microsoft: emits XML with a default namespace prefix on every element
//     (e.g. <ns0:feedback>). We match on local name only via xml.Decoder.
//   - Yahoo: occasionally omits <policy_published>/<pct>, requiring defaults.
//   - All providers: leading UTF-8 BOM appears intermittently — accepted.
//
// Security stance: aggregate reports arrive over SMTP from an arbitrary remote
// and feed a decompression pipeline (zip and gzip), so a "zip bomb" — a small
// archive whose contents inflate to gigabytes — would otherwise crash the
// relay. Every decompression step is wrapped in an io.LimitReader bounded by
// MaxDMARCReportSize (5 MB). The 5 MB cap is two orders of magnitude over the
// largest legitimate aggregate report we've observed in the wild.
//
// The parser is stdlib-only and has no side effects: it does not touch the
// store, does not log to the labeler, and does not depend on the relay
// runtime. Callers persist the parsed AggregateReport via relaystore.
package dmarc
