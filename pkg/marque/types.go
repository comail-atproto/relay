// SPDX-License-Identifier: AGPL-3.0-or-later

// Package marque reads registration and DNS records from Marque
// (https://marque.at) using the at.marque.domain and at.marque.dns lexicons.
// It formats DNS imports and merges additions for an authenticated writer.
// Optional detection can treat failures as absence; DNS reads used for
// publication return errors so failed reads cannot erase existing records.
package marque

import (
	"github.com/comail-atproto/comail-relay/pkg/dns"
	"strings"
)

// DomainRecord holds at.marque.domain registrar state; its rkey is the domain.
type DomainRecord struct {
	Type            string   `json:"$type"`
	Domain          string   `json:"domain"`
	Status          string   `json:"status"`
	DNSSEC          bool     `json:"dnssec,omitempty"`
	AutoRenew       bool     `json:"autoRenew,omitempty"`
	CreatedAt       string   `json:"createdAt,omitempty"`
	RegisteredAt    string   `json:"registeredAt,omitempty"`
	ExpiresAt       string   `json:"expiresAt,omitempty"`
	NameServers     []string `json:"nameServers,omitempty"`
	WhoisPrivacy    string   `json:"whoisPrivacy,omitempty"`
	AtprotoHandle   string   `json:"atprotoHandle,omitempty"`
	AtprotoVerified bool     `json:"atprotoVerified,omitempty"`
}

// DNSRecord is the DNS entry stored in a provider zone.
type DNSRecord = dns.Record

// DNSRecordSet holds the DNS entries in at.marque.dns/<domain>. Writes
// must preserve unrelated entries when merging additions.
type DNSRecordSet struct {
	Type      string      `json:"$type"`
	Domain    string      `json:"domain"`
	Records   []DNSRecord `json:"records"`
	CreatedAt string      `json:"createdAt,omitempty"`
}

// dedupeKey identifies a case-insensitive DNS name and record type.
// MergeRecords decides which values coexist, merge, replace or conflict.
func dedupeKey(r DNSRecord) string {
	return strings.ToLower(r.Name) + "\x00" + strings.ToUpper(r.RecordType)
}
