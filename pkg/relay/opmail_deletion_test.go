// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"errors"
	"strings"
	"testing"
)

// GDPR deletion-mail rendering tests (chainlink #471, scope B4).
//
// These tests pin the locked copy from chainlink #468 / Gitea #655's
// "Update 2026-05-13 PM" comment. The compliance copy was reviewed +
// agreed-on by the operator; tests fail loudly if a future edit drifts
// any visible string. If you need to change the copy, update both the
// template AND the expected substrings here AND get sign-off on
// chainlink #468 — the lock is intentional.

func TestOpMailer_DeletionScheduled_RendersLockedCopy(t *testing.T) {
	m, cap := newTestOpMailer()
	data := DeletionScheduledData{
		Handle:        "alice.bsky.social",
		DeletionDate:  "2026-05-27",
		ReactivateURL: "https://comail.at/account/settings",
		ExportURL:     "https://comail.at/account/settings/data-export",
	}
	msgID, err := m.SendDeletionScheduled(OpMailContext{RelayDomain: "atmos.email"}, "alice@example.org", data)
	if err != nil {
		t.Fatalf("SendDeletionScheduled: %v", err)
	}
	if msgID == "" {
		t.Fatal("empty message id")
	}
	if cap.lastEnvelope.From != "ops@atmos.email" {
		t.Errorf("From envelope = %q, want ops@atmos.email", cap.lastEnvelope.From)
	}
	if cap.lastEnvelope.To != "alice@example.org" {
		t.Errorf("To envelope = %q, want alice@example.org", cap.lastEnvelope.To)
	}

	body := string(cap.lastData)
	wantSubstrings := []string{
		"Subject: Your comail account is scheduled for deletion\r\n",
		"X-Atmos-System-Mail: deletion_scheduled\r\n",
		"You scheduled your comail account (alice.bsky.social) for deletion.",
		"For the next 14 days, your account is paused. You can't send mail during this time.",
		"On 2026-05-27, your data will be permanently deleted.",
		"https://comail.at/account/settings",
		"https://comail.at/account/settings/data-export",
		"Reach out at hi@atmos.email if anything's unclear.",
		"comail",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("deletion_scheduled body missing %q\n--- body ---\n%s", want, body)
		}
	}
}

func TestOpMailer_DeletionScheduled_NoContactEmail(t *testing.T) {
	m, _ := newTestOpMailer()
	_, err := m.SendDeletionScheduled(OpMailContext{RelayDomain: "atmos.email"}, "", DeletionScheduledData{
		Handle: "alice.bsky.social",
	})
	if !errors.Is(err, ErrNoContactEmail) {
		t.Fatalf("err = %v, want ErrNoContactEmail", err)
	}
}

func TestOpMailer_DeletionReminder_RendersLockedCopy(t *testing.T) {
	m, cap := newTestOpMailer()
	data := DeletionReminderData{
		Handle:        "alice.bsky.social",
		DeletionDate:  "2026-05-27",
		ReactivateURL: "https://comail.at/account/settings",
		ExportURL:     "https://comail.at/account/settings/data-export",
	}
	if _, err := m.SendDeletionReminder(OpMailContext{RelayDomain: "atmos.email"}, "alice@example.org", data); err != nil {
		t.Fatalf("SendDeletionReminder: %v", err)
	}

	body := string(cap.lastData)
	wantSubstrings := []string{
		"Subject: Reminder: your comail account deletes in 7 days\r\n",
		"X-Atmos-System-Mail: deletion_reminder\r\n",
		"This is a reminder that your comail account (alice.bsky.social) is scheduled for deletion in 7 days, on 2026-05-27.",
		"Reactivate: https://comail.at/account/settings",
		"Export your data: https://comail.at/account/settings/data-export",
		"comail",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("deletion_reminder body missing %q\n--- body ---\n%s", want, body)
		}
	}
}

func TestOpMailer_DeletionReminder_NoContactEmail(t *testing.T) {
	m, _ := newTestOpMailer()
	_, err := m.SendDeletionReminder(OpMailContext{RelayDomain: "atmos.email"}, "", DeletionReminderData{
		Handle: "alice.bsky.social",
	})
	if !errors.Is(err, ErrNoContactEmail) {
		t.Fatalf("err = %v, want ErrNoContactEmail", err)
	}
}

func TestOpMailer_DeletionExecuted_RendersLockedCopy(t *testing.T) {
	m, cap := newTestOpMailer()
	data := DeletionExecutedData{
		Handle:       "alice.bsky.social",
		ExportURL:    "https://comail.at/account/settings/data-export?token=abc123",
		RetentionURL: "https://comail.at/privacy/data-deletion",
	}
	if _, err := m.SendDeletionExecuted(OpMailContext{RelayDomain: "atmos.email"}, "alice@example.org", data); err != nil {
		t.Fatalf("SendDeletionExecuted: %v", err)
	}

	body := string(cap.lastData)
	wantSubstrings := []string{
		"Subject: Your comail account has been deleted\r\n",
		"X-Atmos-System-Mail: deletion_executed\r\n",
		"Your comail account (alice.bsky.social) has been permanently deleted.",
		"If you exported your data earlier, that download link remains valid for 30 more days: https://comail.at/account/settings/data-export?token=abc123",
		"Some data is retained in anonymized form for compliance and spam-prevention purposes. See our retention policy: https://comail.at/privacy/data-deletion",
		"You're welcome to re-enroll anytime with the same atproto identity. Your fresh start would begin warming from day 0.",
		"comail",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("deletion_executed body missing %q\n--- body ---\n%s", want, body)
		}
	}
}

func TestOpMailer_DeletionExecuted_NoContactEmail(t *testing.T) {
	m, _ := newTestOpMailer()
	_, err := m.SendDeletionExecuted(OpMailContext{RelayDomain: "atmos.email"}, "", DeletionExecutedData{
		Handle: "alice.bsky.social",
	})
	if !errors.Is(err, ErrNoContactEmail) {
		t.Fatalf("err = %v, want ErrNoContactEmail", err)
	}
}
