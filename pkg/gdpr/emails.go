// SPDX-License-Identifier: AGPL-3.0-or-later

package gdpr

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// DeletionMailer sends scheduled, reminder, and executed deletion messages.
// Callers supply recipient data and URLs; message IDs are used for log correlation.
type DeletionMailer interface {
	SendScheduled(ctx context.Context, to string, data DeletionScheduledData) (string, error)
	SendReminder(ctx context.Context, to string, data DeletionReminderData) (string, error)
	SendExecuted(ctx context.Context, to string, data DeletionExecutedData) (string, error)
}

// DeletionScheduledData supplies the scheduled-message template.
type DeletionScheduledData struct {
	// Handle identifies the account in the message.
	Handle string
	// DeletionDate is the caller-formatted cooldown end date.
	DeletionDate string
	// ReactivateURL is the absolute account-settings URL used by the template.
	ReactivateURL string
	// ExportURL is the caller-supplied data-export URL.
	ExportURL string
}

// DeletionReminderData uses the same fields as the scheduled message with
// reminder copy.
type DeletionReminderData struct {
	Handle        string
	DeletionDate  string
	ReactivateURL string
	ExportURL     string
}

// DeletionExecutedData uses a captured handle because the member row may
// already be gone when the executed message is sent.
type DeletionExecutedData struct {
	Handle       string
	ExportURL    string
	RetentionURL string
}

// URLBuilder joins the public origin and deletion-related paths, trimming
// trailing slashes. An empty origin produces relative URLs.
type URLBuilder struct {
	// PublicBase is the public origin for email URLs; use an absolute origin in production.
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

// ExportPostDelete appends an escaped token to the export URL. This helper
// constructs the URL; it does not validate tokens or their expiry.
func (b *URLBuilder) ExportPostDelete(token string) string {
	return b.absolute("/account/settings/data-export") + "?token=" + url.QueryEscape(token)
}

// Retention returns the public retention-policy URL.
func (b *URLBuilder) Retention() string {
	return b.absolute("/privacy/data-deletion")
}

// absolute joins the origin to a path starting with "/".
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

// LogSent records successful mail with hashed DID and recipient identifiers.
func LogSent(kind, did, to, messageID string) {
	log.Printf("gdpr.mail_sent: kind=%s did=%s to=%s message_id=%s", kind, loghash.ForLog(did), loghash.Member(to), messageID)
}

// LogFailed records a mail error with hashed DID and recipient identifiers.
func LogFailed(kind, did, to string, err error) {
	log.Printf("gdpr.mail_failed: kind=%s did=%s to=%s error=%v", kind, loghash.ForLog(did), loghash.Member(to), err)
}

// SendScheduled delegates to the mailer, logs the outcome, and returns send errors.
func SendScheduled(ctx context.Context, mailer DeletionMailer, did, to string, data DeletionScheduledData) error {
	if mailer == nil {
		return fmt.Errorf("gdpr.SendScheduled: mailer required")
	}
	id, err := mailer.SendScheduled(ctx, to, data)
	if err != nil {
		LogFailed("scheduled", did, to, err)
		return err
	}
	LogSent("scheduled", did, to, id)
	return nil
}

// SendReminder mirrors SendScheduled for the day-7 reminder path.
func SendReminder(ctx context.Context, mailer DeletionMailer, did, to string, data DeletionReminderData) error {
	if mailer == nil {
		return fmt.Errorf("gdpr.SendReminder: mailer required")
	}
	id, err := mailer.SendReminder(ctx, to, data)
	if err != nil {
		LogFailed("reminder", did, to, err)
		return err
	}
	LogSent("reminder", did, to, id)
	return nil
}

// SendExecuted mirrors SendScheduled for the post-hard-delete path.
func SendExecuted(ctx context.Context, mailer DeletionMailer, did, to string, data DeletionExecutedData) error {
	if mailer == nil {
		return fmt.Errorf("gdpr.SendExecuted: mailer required")
	}
	id, err := mailer.SendExecuted(ctx, to, data)
	if err != nil {
		LogFailed("executed", did, to, err)
		return err
	}
	LogSent("executed", did, to, id)
	return nil
}
