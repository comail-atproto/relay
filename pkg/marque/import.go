// SPDX-License-Identifier: AGPL-3.0-or-later

package marque

import (
	"fmt"
	"strings"
)

// FormatImport renders tab-separated TYPE, NAME, TTL and VALUE rows for
// Marque import. Names must already be relative to the zone ("@" at apex).
// Values stay unquoted because the importer stores quote characters
// literally; tabs separate values containing spaces or semicolons. Zero TTL
// defaults to 3600. Rows without a type or name are skipped, and no priority
// column is emitted.
func FormatImport(records []DNSRecord) string {
	if len(records) == 0 {
		return ""
	}
	var b strings.Builder
	for i, r := range records {
		if r.RecordType == "" || r.Name == "" {
			continue
		}
		ttl := r.TTL
		if ttl == 0 {
			ttl = 3600
		}
		fmt.Fprintf(&b, "%s\t%s\t%d\t%s", r.RecordType, r.Name, ttl, r.Value)
		if i < len(records)-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// RelativeName converts a case-insensitive apex match to "@" and removes
// a matching .<domain> suffix while preserving the remaining name
// spelling. Unmatched, already-relative and empty inputs pass through.
func RelativeName(fqdn, domain string) string {
	if fqdn == "" || domain == "" {
		return fqdn
	}
	if strings.EqualFold(fqdn, domain) {
		return "@"
	}
	suffix := "." + domain
	if strings.HasSuffix(strings.ToLower(fqdn), strings.ToLower(suffix)) {
		return fqdn[:len(fqdn)-len(suffix)]
	}
	return fqdn
}
