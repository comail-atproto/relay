// SPDX-License-Identifier: AGPL-3.0-or-later

package gdpr

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// ExportSchemaVersion identifies the JSON contract for export readers.
// Increment the minor version for additions and the major version for renames
// or removals.
const ExportSchemaVersion = "1.0"

// ExportPayload contains the member export. The source scopes rows to the
// requesting DID; the builder hashes suppression and send-test addresses.
type ExportPayload struct {
	SchemaVersion string              `json:"schemaVersion"`
	ExportedAt    string              `json:"exportedAt"`
	DID           string              `json:"did"`
	Handle        string              `json:"handle,omitempty"`
	Member        *MemberExport       `json:"member,omitempty"`
	Domains       []DomainExport      `json:"domains"`
	OAuthSignins  []SigninExport      `json:"oauthSignins"`
	Suppressions  []SuppressionExport `json:"suppressions"`
	SendTests     []SendTestExport    `json:"sendTests"`
	Notes         []string            `json:"notes"`
}

// MemberExport contains account state, limits, terms, and contact details.
type MemberExport struct {
	Status          string `json:"status"`
	SuspendReason   string `json:"suspendReason,omitempty"`
	SendCount       int64  `json:"sendCount"`
	HourlyLimit     int    `json:"hourlyLimit"`
	DailyLimit      int    `json:"dailyLimit"`
	DIDVerified     bool   `json:"didVerified"`
	TermsAcceptedAt string `json:"termsAcceptedAt,omitempty"`
	TermsVersion    string `json:"termsVersion,omitempty"`
	ContactEmail    string `json:"contactEmail,omitempty"`
	EmailVerified   bool   `json:"emailVerified"`
	CreatedAt       string `json:"createdAt"`
	UpdatedAt       string `json:"updatedAt"`
}

// DomainExport includes the public DKIM selector and attestation record key,
// excluding DKIM private-key material from the plaintext JSON export.
type DomainExport struct {
	Domain          string `json:"domain"`
	DKIMSelector    string `json:"dkimSelector,omitempty"`
	AttestationRkey string `json:"attestationRkey,omitempty"`
	ContactEmail    string `json:"contactEmail,omitempty"`
	CreatedAt       string `json:"createdAt"`
}

// SigninExport contains the member's sign-in metadata.
type SigninExport struct {
	Flow      string `json:"flow"`
	PDS       string `json:"pds,omitempty"`
	Domain    string `json:"domain,omitempty"`
	CreatedAt string `json:"createdAt"`
}

// SuppressionExport retains suppression source and time with a DID-scoped
// recipient hash. The anonymization salt remains operator-only.
type SuppressionExport struct {
	RecipientHash string `json:"recipientHash"`
	Source        string `json:"source"`
	CreatedAt     string `json:"createdAt"`
}

// SendTestExport contains aggregate counts with a hashed receiver address.
type SendTestExport struct {
	Domain       string `json:"domain"`
	ReceiverHash string `json:"receiverHash"`
	Count        int    `json:"count"`
	LastSentAt   string `json:"lastSentAt"`
	LastStatus   string `json:"lastStatus,omitempty"`
}

// ExportSource supplies member-scoped rows. BuildExport relies on the source
// to enforce ownership and hashes raw suppression and send-test addresses.
type ExportSource interface {
	GetMemberRaw(ctx context.Context, did string) (member *MemberExport, err error)
	ListDomainsRaw(ctx context.Context, did string) ([]DomainExport, error)
	ListOAuthSigninsRaw(ctx context.Context, did string, since time.Time) ([]SigninExport, error)
	// ListSuppressionsRaw must return RAW recipient addresses; the
	// builder hashes them before placing in the export. Pre-hashed
	// rows (already "anon:" prefixed) are passed through verbatim.
	ListSuppressionsRaw(ctx context.Context, did string) ([]SuppressionRaw, error)
	ListSendTestsRaw(ctx context.Context, did string) ([]SendTestRaw, error)
}

// SuppressionRaw is the input to the builder for suppressions.
type SuppressionRaw struct {
	Recipient string
	Source    string
	CreatedAt string
}

// SendTestRaw is the input to the builder for send-tests.
type SendTestRaw struct {
	Domain     string
	Receiver   string
	Count      int
	LastSentAt string
	LastStatus string
}

// BuildExport reads member-scoped rows from the source and hashes raw recipient
// and receiver addresses. Already-anonymized and empty values pass through.
// The caller supplies identity and export time; sign-in history uses the
// AuditLogRetention lookback.
func BuildExport(ctx context.Context, src ExportSource, did, handle string, now time.Time) (*ExportPayload, error) {
	member, err := src.GetMemberRaw(ctx, did)
	if err != nil {
		return nil, err
	}
	domains, err := src.ListDomainsRaw(ctx, did)
	if err != nil {
		return nil, err
	}
	signinsSince := now.Add(-AuditLogRetention)
	signins, err := src.ListOAuthSigninsRaw(ctx, did, signinsSince)
	if err != nil {
		return nil, err
	}
	supRaw, err := src.ListSuppressionsRaw(ctx, did)
	if err != nil {
		return nil, err
	}
	sendTestsRaw, err := src.ListSendTestsRaw(ctx, did)
	if err != nil {
		return nil, err
	}

	out := &ExportPayload{
		SchemaVersion: ExportSchemaVersion,
		ExportedAt:    now.UTC().Format(time.RFC3339),
		DID:           did,
		Handle:        handle,
		Member:        member,
		Domains:       domains,
		OAuthSignins:  signins,
		Notes: []string{
			"This export contains your account data as held by comail. See https://comail.at/privacy/data-deletion for the full retention policy.",
			"Recipient and receiver addresses are third-party personal data. They are exported as salted hashes — you can prove a specific address is on the list by recomputing the hash with the same salt, but the salt is operator-only.",
			"Message bodies are never retained beyond the send queue and are not included in this export.",
		},
	}

	out.Suppressions = make([]SuppressionExport, 0, len(supRaw))
	for _, s := range supRaw {
		hashed := s.Recipient
		if !IsAnonymized(s.Recipient) && s.Recipient != "" {
			hashed = AnonymizeRecipient(did, s.Recipient)
		}
		out.Suppressions = append(out.Suppressions, SuppressionExport{
			RecipientHash: hashed,
			Source:        s.Source,
			CreatedAt:     s.CreatedAt,
		})
	}

	out.SendTests = make([]SendTestExport, 0, len(sendTestsRaw))
	for _, s := range sendTestsRaw {
		hashed := s.Receiver
		if !IsAnonymized(s.Receiver) && s.Receiver != "" {
			hashed = AnonymizeRecipient(did, s.Receiver)
		}
		out.SendTests = append(out.SendTests, SendTestExport{
			Domain:       s.Domain,
			ReceiverHash: hashed,
			Count:        s.Count,
			LastSentAt:   s.LastSentAt,
			LastStatus:   s.LastStatus,
		})
	}
	return out, nil
}

// ExportFilename uses the first 12 hexadecimal SHA-256 characters of the DID
// and Unix seconds. Negative timestamps become zero; the name contains no
// raw DID, colons, or slashes.
func ExportFilename(did string, now time.Time) string {
	sum := sha256.Sum256([]byte(did))
	short := hex.EncodeToString(sum[:])
	if len(short) > 12 {
		short = short[:12]
	}
	short = strings.ToLower(short)
	ts := now.UTC().Unix()
	if ts < 0 {
		ts = 0
	}
	return "comail-export-" + short + "-" + strconv.FormatInt(ts, 10) + ".json"
}
