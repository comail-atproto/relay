// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"github.com/comail-atproto/comail-relay/pkg/gdpr"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"log"
	"net/http"
	"strings"
	"time"
)

type DeletionExportSource interface {
	// ListMemberDomains returns the member's enrolled domains.
	ListMemberDomains(ctx context.Context, did string) ([]relaystore.MemberDomain, error)
	// ListSuppressions returns owned rows; the export hashes recipient addresses.
	ListSuppressions(ctx context.Context, memberDID string) ([]relaystore.Suppression, error)
	// GetMember returns the member row (status, contact_email,
	// created_at) for the export manifest.
	GetMember(ctx context.Context, did string) (*relaystore.Member, error)
}

// WriteAccountExport writes only owner-visible columns after validating the
// member and anonymization salt. Private signing keys and hashes never export.
func WriteAccountExport(w http.ResponseWriter, r *http.Request, source DeletionExportSource, did, handle string) {
	// Require an existing member before exporting; deleted-session DIDs return 404.
	member, err := source.GetMember(r.Context(), did)
	if err != nil || member == nil {
		http.Error(w, "member not found", http.StatusNotFound)
		return
	}

	domains, err := source.ListMemberDomains(r.Context(), did)
	if err != nil {
		log.Printf("account.delete.export: did=%s ListMemberDomains: %v", loghash.ForLog(did), err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	suppressions, err := source.ListSuppressions(r.Context(), did)
	if err != nil {
		log.Printf("account.delete.export: did=%s ListSuppressions: %v", loghash.ForLog(did), err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Suppression recipients belong to third parties and must be exported as
	// DID-scoped, salted hashes. Require GDPR_ANON_SALT before writing ZIP headers
	// so an unavailable salt fails closed without a partial response.
	if _, saltErr := gdpr.RequireSalt(); saltErr != nil {
		log.Printf("account.delete.export: did=%s anon salt unavailable: %v", loghash.ForLog(did), saltErr)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="comail-export.zip"`)
	w.Header().Set("X-Atmos-State", "account-deletion-export")
	w.WriteHeader(http.StatusOK)

	zw := zip.NewWriter(w)
	defer zw.Close()

	manifest := map[string]any{
		"schemaVersion": 1,
		"generatedAt":   time.Now().UTC().Format(time.RFC3339),
		"did":           did,
		"handle":        handle,
		"contents": []string{
			"manifest.json",
			"member.json",
			"domains/*.json",
			"suppressions.json",
		},
	}
	if err := writeZipJSON(zw, "manifest.json", manifest); err != nil {
		log.Printf("account.delete.export: did=%s write manifest: %v", loghash.ForLog(did), err)
		return
	}

	memberExport := map[string]any{
		"did":             member.DID,
		"handle":          handle,
		"status":          member.Status,
		"contactEmail":    member.ContactEmail,
		"emailVerified":   member.EmailVerified,
		"createdAt":       member.CreatedAt.UTC().Format(time.RFC3339),
		"updatedAt":       member.UpdatedAt.UTC().Format(time.RFC3339),
		"termsAcceptedAt": member.TermsAcceptedAt.UTC().Format(time.RFC3339),
		"termsVersion":    member.TermsVersion,
	}
	if err := writeZipJSON(zw, "member.json", memberExport); err != nil {
		log.Printf("account.delete.export: did=%s write member: %v", loghash.ForLog(did), err)
		return
	}

	for _, d := range domains {
		entry := map[string]any{
			"domain":               d.Domain,
			"dkimSelector":         d.DKIMSelector,
			"attestationPublished": d.AttestationRkey != "",
			"attestationRkey":      d.AttestationRkey,
			"createdAt":            d.CreatedAt.UTC().Format(time.RFC3339),
		}
		path := fmt.Sprintf("domains/%s.json", sanitizeZipPath(d.Domain))
		if err := writeZipJSON(zw, path, entry); err != nil {
			log.Printf("account.delete.export: did=%s write domain %s: %v", loghash.ForLog(did), d.Domain, err)
			return
		}
	}
	suppEntries := make([]map[string]any, 0, len(suppressions))
	for _, s := range suppressions {
		// Keep empty or already-anonymized recipients unchanged to avoid double hashing.
		recipient := s.RecipientAddr
		if recipient != "" && !gdpr.IsAnonymized(recipient) {
			recipient = gdpr.AnonymizeRecipient(did, recipient)
		}
		suppEntries = append(suppEntries, map[string]any{
			"recipient": recipient,
			"source":    s.Source,
			"createdAt": s.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	if err := writeZipJSON(zw, "suppressions.json", suppEntries); err != nil {
		log.Printf("account.delete.export: did=%s write suppressions: %v", loghash.ForLog(did), err)
		return
	}
}

// writeZipJSON encodes an archive entry with two-space JSON indentation.
func writeZipJSON(zw *zip.Writer, name string, v any) error {
	f, err := zw.Create(name)
	if err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	return nil
}

// sanitizeZipPath replaces slashes, backslashes, and .. so domain-derived
// entry names cannot escape the archive root.
func sanitizeZipPath(s string) string {
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "\\", "_")
	s = strings.ReplaceAll(s, "..", "_")
	return s
}
