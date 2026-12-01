// SPDX-License-Identifier: AGPL-3.0-or-later

package gdpr

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type captureMailer struct {
	scheduledTo   string
	scheduledData DeletionScheduledData
	reminderTo    string
	reminderData  DeletionReminderData
	executedTo    string
	executedData  DeletionExecutedData
	returnErr     error
	calls         int
}

func (c *captureMailer) SendScheduled(ctx context.Context, to string, data DeletionScheduledData) (string, error) {
	c.calls++
	c.scheduledTo = to
	c.scheduledData = data
	return "scheduled-msgid", c.returnErr
}

func (c *captureMailer) SendReminder(ctx context.Context, to string, data DeletionReminderData) (string, error) {
	c.calls++
	c.reminderTo = to
	c.reminderData = data
	return "reminder-msgid", c.returnErr
}

func (c *captureMailer) SendExecuted(ctx context.Context, to string, data DeletionExecutedData) (string, error) {
	c.calls++
	c.executedTo = to
	c.executedData = data
	return "executed-msgid", c.returnErr
}

func TestURLBuilder_AbsoluteJoin(t *testing.T) {
	cases := []struct {
		name       string
		publicBase string
		method     func(*URLBuilder) string
		want       string
	}{
		{"reactivate happy path", "https://comail.at", (*URLBuilder).Reactivate, "https://comail.at/account/settings"},
		{"export during cooldown", "https://comail.at", (*URLBuilder).ExportDuringCooldown, "https://comail.at/account/settings/data-export"},
		{"retention", "https://comail.at", (*URLBuilder).Retention, "https://comail.at/privacy/data-deletion"},
		{"trims trailing slash", "https://comail.at/", (*URLBuilder).Reactivate, "https://comail.at/account/settings"},
		{"empty base falls back to relative", "", (*URLBuilder).Reactivate, "/account/settings"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &URLBuilder{PublicBase: tc.publicBase}
			got := tc.method(b)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestURLBuilder_ExportPostDeleteEscapesToken(t *testing.T) {
	b := &URLBuilder{PublicBase: "https://comail.at"}
	got := b.ExportPostDelete("abc?def&ghi")
	want := "https://comail.at/account/settings/data-export?token=abc%3Fdef%26ghi"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestFormatDeletionDate_UTC(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("America/New_York not in tzdata: %v", err)
	}
	in := time.Date(2026, 5, 26, 23, 30, 0, 0, loc) // 03:30 UTC on the 27th
	if got := FormatDeletionDate(in); got != "2026-05-27" {
		t.Errorf("got %q, want 2026-05-27", got)
	}
}

func TestSendScheduled_DelegatesAndLogs(t *testing.T) {
	cap := &captureMailer{}
	data := DeletionScheduledData{
		Handle:        "alice.bsky.social",
		DeletionDate:  "2026-05-27",
		ReactivateURL: "https://comail.at/account/settings",
		ExportURL:     "https://comail.at/account/settings/data-export",
	}
	if err := SendScheduled(context.Background(), cap, "did:plc:abc", "alice@example.org", data); err != nil {
		t.Fatalf("SendScheduled: %v", err)
	}
	if cap.scheduledTo != "alice@example.org" {
		t.Errorf("to = %q, want alice@example.org", cap.scheduledTo)
	}
	if cap.scheduledData.Handle != "alice.bsky.social" {
		t.Errorf("handle = %q, want alice.bsky.social", cap.scheduledData.Handle)
	}
}

func TestSendScheduled_PropagatesMailerError(t *testing.T) {
	want := errors.New("smtp boom")
	cap := &captureMailer{returnErr: want}
	got := SendScheduled(context.Background(), cap, "did:plc:abc", "alice@example.org", DeletionScheduledData{})
	if !errors.Is(got, want) {
		t.Fatalf("err = %v, want %v", got, want)
	}
}

func TestSendScheduled_NilMailer(t *testing.T) {
	err := SendScheduled(context.Background(), nil, "did:plc:abc", "alice@example.org", DeletionScheduledData{})
	if err == nil || !strings.Contains(err.Error(), "mailer required") {
		t.Fatalf("err = %v, want 'mailer required'", err)
	}
}

func TestSendReminder_Delegates(t *testing.T) {
	cap := &captureMailer{}
	if err := SendReminder(context.Background(), cap, "did:plc:abc", "alice@example.org", DeletionReminderData{
		Handle: "alice.bsky.social",
	}); err != nil {
		t.Fatalf("SendReminder: %v", err)
	}
	if cap.reminderData.Handle != "alice.bsky.social" {
		t.Errorf("handle = %q", cap.reminderData.Handle)
	}
}

func TestSendExecuted_Delegates(t *testing.T) {
	cap := &captureMailer{}
	data := DeletionExecutedData{
		Handle:       "alice.bsky.social",
		ExportURL:    "https://comail.at/account/settings/data-export?token=xyz",
		RetentionURL: "https://comail.at/privacy/data-deletion",
	}
	if err := SendExecuted(context.Background(), cap, "did:plc:abc", "alice@example.org", data); err != nil {
		t.Fatalf("SendExecuted: %v", err)
	}
	if cap.executedData.ExportURL != data.ExportURL {
		t.Errorf("ExportURL = %q, want %q", cap.executedData.ExportURL, data.ExportURL)
	}
}
