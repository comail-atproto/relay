// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCreateUnverifiedMember_WritesExpectedShape(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:signupshape123"
	handle := "scott.test"
	email := "member@example.com"

	rawToken, err := s.CreateUnverifiedMember(ctx, did, handle, email)
	if err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}
	if rawToken == "" {
		t.Fatal("rawToken is empty")
	}
	if len(rawToken) != 64 {
		t.Errorf("rawToken length = %d, want 64 (hex of 32 bytes)", len(rawToken))
	}

	var (
		status, contactEmail, storedToken, expires string
		didVerified, emailVerified                 int
	)
	if err := s.db.QueryRow(
		`SELECT status, did_verified, contact_email, email_verified, email_verify_token, email_verify_expires
		   FROM members WHERE did = ?`, did,
	).Scan(&status, &didVerified, &contactEmail, &emailVerified, &storedToken, &expires); err != nil {
		t.Fatalf("read row: %v", err)
	}

	if status != StatusEmailUnverified {
		t.Errorf("status = %q, want %q", status, StatusEmailUnverified)
	}
	if didVerified != 1 {
		t.Errorf("did_verified = %d, want 1 (OAuth proved DID)", didVerified)
	}
	if contactEmail != email {
		t.Errorf("contact_email = %q, want %q", contactEmail, email)
	}
	if emailVerified != 0 {
		t.Errorf("email_verified = %d, want 0 before verify click", emailVerified)
	}
	if storedToken == rawToken {
		t.Fatal("stored token equals raw token — token MUST be hashed at rest")
	}
	if storedToken != hashEmailVerifyToken(rawToken) {
		t.Error("stored token is not the sha256 hash of raw token")
	}
	if expires == "" {
		t.Error("email_verify_expires is empty; expected RFC3339 timestamp")
	}

	// Zero limits would block sends; signup must store the configured defaults.
	member, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if member.HourlyLimit != DefaultHourlyLimit {
		t.Errorf("hourly_limit = %d, want %d", member.HourlyLimit, DefaultHourlyLimit)
	}
	if member.DailyLimit != DefaultDailyLimit {
		t.Errorf("daily_limit = %d, want %d", member.DailyLimit, DefaultDailyLimit)
	}
}

func TestCreateUnverifiedMember_RejectsEmptyInputs(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if _, err := s.CreateUnverifiedMember(ctx, "", "", "x@example.com"); err == nil {
		t.Error("expected error on empty did, got nil")
	}
	if _, err := s.CreateUnverifiedMember(ctx, "did:plc:abc", "h", ""); err == nil {
		t.Error("expected error on empty contact email, got nil")
	}
}

func TestVerifyMemberEmail_HappyPath(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:happypath123"
	rawToken, err := s.CreateUnverifiedMember(ctx, did, "h", "member@example.com")
	if err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}

	if err := s.VerifyMemberEmail(ctx, did, rawToken); err != nil {
		t.Fatalf("VerifyMemberEmail: %v", err)
	}

	var (
		status, storedToken, expires string
		emailVerified                int
	)
	if err := s.db.QueryRow(
		`SELECT status, email_verified, email_verify_token, email_verify_expires FROM members WHERE did = ?`, did,
	).Scan(&status, &emailVerified, &storedToken, &expires); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if status != StatusNoDomain {
		t.Errorf("post-verify status = %q, want %q", status, StatusNoDomain)
	}
	if emailVerified != 1 {
		t.Errorf("email_verified = %d, want 1", emailVerified)
	}
	if storedToken != "" {
		t.Error("token still stored after success — leak risk")
	}
	if expires != "" {
		t.Error("expires still stored after success")
	}
}

func TestVerifyMemberEmail_RejectsExpired(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:expired123"
	rawToken, err := s.CreateUnverifiedMember(ctx, did, "h", "member@example.com")
	if err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}
	if _, err := s.db.Exec(
		`UPDATE members SET email_verify_expires = ? WHERE did = ?`,
		formatTime(time.Now().UTC().Add(-1*time.Hour)), did,
	); err != nil {
		t.Fatalf("backdate expiry: %v", err)
	}

	err = s.VerifyMemberEmail(ctx, did, rawToken)
	if !errors.Is(err, ErrEmailVerifyExpired) {
		t.Fatalf("err = %v, want ErrEmailVerifyExpired", err)
	}

	var storedToken string
	if err := s.db.QueryRow(`SELECT email_verify_token FROM members WHERE did = ?`, did).Scan(&storedToken); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if storedToken != "" {
		t.Error("expired token not cleared; leaked link could be retried")
	}
}

func TestVerifyMemberEmail_RejectsMismatch(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:mismatch123"
	if _, err := s.CreateUnverifiedMember(ctx, did, "h", "member@example.com"); err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}

	err := s.VerifyMemberEmail(ctx, did, strings.Repeat("0", 64))
	if !errors.Is(err, ErrEmailVerifyTokenMismatch) {
		t.Fatalf("err = %v, want ErrEmailVerifyTokenMismatch", err)
	}

	// A bad token must not change account status.
	var status string
	if err := s.db.QueryRow(`SELECT status FROM members WHERE did = ?`, did).Scan(&status); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if status != StatusEmailUnverified {
		t.Errorf("status changed on bad token: %q", status)
	}
}

func TestVerifyMemberEmail_RejectsAlreadyVerified(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:already123"
	rawToken, err := s.CreateUnverifiedMember(ctx, did, "h", "member@example.com")
	if err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}
	if err := s.VerifyMemberEmail(ctx, did, rawToken); err != nil {
		t.Fatalf("first verify: %v", err)
	}

	err = s.VerifyMemberEmail(ctx, did, rawToken)
	if !errors.Is(err, ErrEmailAlreadyVerified) {
		t.Fatalf("err = %v, want ErrEmailAlreadyVerified", err)
	}
}

func TestVerifyMemberEmail_RejectsUnknownDID(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	err := s.VerifyMemberEmail(ctx, "did:plc:nonexistent", strings.Repeat("a", 64))
	if !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("err = %v, want ErrMemberNotFound", err)
	}
}

func TestVerifyMemberEmail_DoesNotPromoteAlreadyActive(t *testing.T) {
	// Verification must preserve a member already promoted by an operator.
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:promoted123"
	rawToken, err := s.CreateUnverifiedMember(ctx, did, "h", "member@example.com")
	if err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}
	if _, err := s.db.Exec(
		`UPDATE members SET status = ? WHERE did = ?`,
		StatusActive, did,
	); err != nil {
		t.Fatalf("force-active: %v", err)
	}

	if err := s.VerifyMemberEmail(ctx, did, rawToken); err != nil {
		t.Fatalf("VerifyMemberEmail: %v", err)
	}
	var status string
	if err := s.db.QueryRow(`SELECT status FROM members WHERE did = ?`, did).Scan(&status); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if status != StatusActive {
		t.Errorf("verify regressed promoted member: status = %q, want %q", status, StatusActive)
	}
}

func TestUpsertEmailUnverifiedMember_InsertsWhenAbsent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:upsert-insert"
	rawToken, err := s.UpsertEmailUnverifiedMember(ctx, did, "alice.test", "alice@example.com")
	if err != nil {
		t.Fatalf("UpsertEmailUnverifiedMember: %v", err)
	}
	if len(rawToken) != 64 {
		t.Errorf("rawToken length = %d, want 64 hex chars", len(rawToken))
	}
	var (
		status, contactEmail, storedToken string
		didVerified                       int
	)
	if err := s.db.QueryRow(
		`SELECT status, did_verified, contact_email, email_verify_token FROM members WHERE did = ?`, did,
	).Scan(&status, &didVerified, &contactEmail, &storedToken); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if status != StatusEmailUnverified {
		t.Errorf("status = %q, want %q", status, StatusEmailUnverified)
	}
	if didVerified != 1 {
		t.Errorf("did_verified = %d, want 1 (OAuth attestation)", didVerified)
	}
	if contactEmail != "alice@example.com" {
		t.Errorf("contact_email = %q, want alice@example.com", contactEmail)
	}
	if storedToken != hashEmailVerifyToken(rawToken) {
		t.Error("stored token must be the sha256 hash of the returned raw token")
	}

	member, err := s.GetMember(ctx, did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if member.HourlyLimit != DefaultHourlyLimit {
		t.Errorf("hourly_limit = %d, want %d", member.HourlyLimit, DefaultHourlyLimit)
	}
	if member.DailyLimit != DefaultDailyLimit {
		t.Errorf("daily_limit = %d, want %d", member.DailyLimit, DefaultDailyLimit)
	}
}

func TestUpsertEmailUnverifiedMember_OverwritesPlaceholder(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:upsert-overwrite"
	if _, err := s.CreateUnverifiedMember(ctx, did, "h", "old@example.com"); err != nil {
		t.Fatalf("seed placeholder: %v", err)
	}

	rawToken, err := s.UpsertEmailUnverifiedMember(ctx, did, "alice.test", "new@example.com")
	if err != nil {
		t.Fatalf("UpsertEmailUnverifiedMember: %v", err)
	}

	var rowCount int
	if err := s.db.QueryRow(`SELECT count(*) FROM members WHERE did = ?`, did).Scan(&rowCount); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if rowCount != 1 {
		t.Errorf("row count = %d, want 1 (overwrite, not duplicate)", rowCount)
	}

	var contactEmail, storedToken string
	if err := s.db.QueryRow(
		`SELECT contact_email, email_verify_token FROM members WHERE did = ?`, did,
	).Scan(&contactEmail, &storedToken); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if contactEmail != "new@example.com" {
		t.Errorf("contact_email = %q, want new@example.com (overwrite failed)", contactEmail)
	}
	if storedToken != hashEmailVerifyToken(rawToken) {
		t.Error("stored token must be the new hash post-overwrite")
	}
}

func TestUpsertEmailUnverifiedMember_RefusesActive(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	for _, st := range []string{StatusActive, StatusNoDomain, StatusPending, StatusSuspended} {
		did := "did:plc:status-" + st
		if _, err := s.CreateUnverifiedMember(ctx, did, "h", "x@example.com"); err != nil {
			t.Fatalf("seed: %v", err)
		}
		if _, err := s.db.Exec(`UPDATE members SET status = ? WHERE did = ?`, st, did); err != nil {
			t.Fatalf("force-status %q: %v", st, err)
		}

		_, err := s.UpsertEmailUnverifiedMember(ctx, did, "h", "new@example.com")
		if !errors.Is(err, ErrSignupBlockedByStatus) {
			t.Errorf("status=%q: err = %v, want ErrSignupBlockedByStatus", st, err)
		}

		var contactEmail string
		if err := s.db.QueryRow(`SELECT contact_email FROM members WHERE did = ?`, did).Scan(&contactEmail); err != nil {
			t.Fatalf("read row: %v", err)
		}
		if contactEmail != "x@example.com" {
			t.Errorf("status=%q: contact_email mutated to %q (want x@example.com)", st, contactEmail)
		}
	}
}

func TestIsMemberEmailVerified_AccountColumn(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:isverif-account"
	rawToken, err := s.CreateUnverifiedMember(ctx, did, "h", "member@example.com")
	if err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}
	if v, err := s.IsMemberEmailVerified(ctx, did); err != nil || v {
		t.Fatalf("pre-verify: IsMemberEmailVerified = (%v, %v), want (false, nil)", v, err)
	}
	if err := s.VerifyMemberEmail(ctx, did, rawToken); err != nil {
		t.Fatalf("VerifyMemberEmail: %v", err)
	}
	if v, err := s.IsMemberEmailVerified(ctx, did); err != nil || !v {
		t.Fatalf("post-verify: IsMemberEmailVerified = (%v, %v), want (true, nil)", v, err)
	}
}

func TestIsMemberEmailVerified_NotVerified(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:isverif-no"
	if _, err := s.CreateUnverifiedMember(ctx, did, "h", "member@example.com"); err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}
	got, err := s.IsMemberEmailVerified(ctx, did)
	if err != nil {
		t.Fatalf("IsMemberEmailVerified: %v", err)
	}
	if got {
		t.Error("IsMemberEmailVerified = true; want false (no flag set anywhere)")
	}
}

func TestIsMemberEmailVerified_UnknownDID(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	got, err := s.IsMemberEmailVerified(ctx, "did:plc:nobody-here")
	if err != nil {
		t.Fatalf("IsMemberEmailVerified: %v", err)
	}
	if got {
		t.Error("IsMemberEmailVerified for unknown DID = true; want false")
	}
}

func TestSetPendingEmail_StagesNewWithoutTouchingContact(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:setpending111111111"
	rawInitial, err := s.CreateUnverifiedMember(ctx, did, "h", "old@example.com")
	if err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}
	if err := s.VerifyMemberEmail(ctx, did, rawInitial); err != nil {
		t.Fatalf("initial verify: %v", err)
	}

	rawToken, err := s.SetPendingEmail(ctx, did, "new@example.com")
	if err != nil {
		t.Fatalf("SetPendingEmail: %v", err)
	}
	if rawToken == "" {
		t.Fatal("SetPendingEmail returned empty token")
	}

	var (
		contactEmail, pendingEmail, storedToken string
		emailVerified                           int
	)
	if err := s.db.QueryRow(
		`SELECT contact_email, pending_email, email_verified, email_verify_token FROM members WHERE did = ?`, did,
	).Scan(&contactEmail, &pendingEmail, &emailVerified, &storedToken); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if contactEmail != "old@example.com" {
		t.Errorf("contact_email mutated; got %q want %q", contactEmail, "old@example.com")
	}
	if pendingEmail != "new@example.com" {
		t.Errorf("pending_email = %q, want new@example.com", pendingEmail)
	}
	if emailVerified != 1 {
		t.Errorf("email_verified flipped to %d; SetPendingEmail must not affect it", emailVerified)
	}
	if storedToken == "" {
		t.Error("email_verify_token must be set to the new token's hash")
	}
}

func TestVerifyMemberEmail_PromotesPending(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	did := "did:plc:promotepending2222"
	rawInitial, err := s.CreateUnverifiedMember(ctx, did, "h", "old@example.com")
	if err != nil {
		t.Fatalf("CreateUnverifiedMember: %v", err)
	}
	if err := s.VerifyMemberEmail(ctx, did, rawInitial); err != nil {
		t.Fatalf("initial verify: %v", err)
	}

	rawChangeToken, err := s.SetPendingEmail(ctx, did, "new@example.com")
	if err != nil {
		t.Fatalf("SetPendingEmail: %v", err)
	}
	if err := s.VerifyMemberEmail(ctx, did, rawChangeToken); err != nil {
		t.Fatalf("VerifyMemberEmail (change branch): %v", err)
	}

	var (
		contactEmail, pendingEmail, storedToken string
		emailVerified                           int
	)
	if err := s.db.QueryRow(
		`SELECT contact_email, pending_email, email_verified, email_verify_token FROM members WHERE did = ?`, did,
	).Scan(&contactEmail, &pendingEmail, &emailVerified, &storedToken); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if contactEmail != "new@example.com" {
		t.Errorf("contact_email = %q, want new@example.com (promoted from pending)", contactEmail)
	}
	if pendingEmail != "" {
		t.Errorf("pending_email = %q, want empty after promotion", pendingEmail)
	}
	if emailVerified != 1 {
		t.Errorf("email_verified = %d, must stay 1 across the change flow", emailVerified)
	}
	if storedToken != "" {
		t.Error("email_verify_token must be cleared after the change is committed")
	}
}
