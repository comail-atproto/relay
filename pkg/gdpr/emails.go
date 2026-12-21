// SPDX-License-Identifier: AGPL-3.0-or-later

package gdpr

import (
	"strings"
	"time"
)

// URLBuilder joins the public origin and deletion-related paths, trimming
// trailing slashes. An empty origin produces relative URLs.
type URLBuilder struct {
	PublicBase string
}

// Reactivate returns the account-settings URL.
func (b *URLBuilder) Reactivate() string {
	return b.absolute("/account/settings")
}

// ExportDuringCooldown returns the session-authenticated export URL.
func (b *URLBuilder) ExportDuringCooldown() string {
	return b.absolute("/account/settings/data-export")
}

// Retention returns the public retention-policy URL.
func (b *URLBuilder) Retention() string {
	return b.absolute("/privacy/data-deletion")
}

func (b *URLBuilder) absolute(path string) string {
	base := strings.TrimRight(b.PublicBase, "/")
	if base == "" {
		return path
	}
	return base + path
}

// FormatDeletionDate returns YYYY-MM-DD in UTC.
func FormatDeletionDate(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}
