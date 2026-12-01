// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"testing"

	"github.com/emersion/go-smtp"
)

func TestSMTPRecipientCheck_DefersOnlyCoolingRecipient(t *testing.T) {
	type sessionContextKey struct{}
	member := &AuthMember{DID: "did:plc:cooldown", Domain: "sender.test"}
	ctx := context.WithValue(t.Context(), sessionContextKey{}, "session")
	server := &SMTPServer{}
	checks := 0
	server.SetRecipientCheck(func(got context.Context, gotMember *AuthMember, recipient string) error {
		checks++
		if got != ctx || gotMember != member {
			t.Fatal("recipient check lost session context or identity")
		}
		if recipient == "cooling@receiver.test" {
			return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 7, 0}, Message: "recipient cooling"}
		}
		return nil
	})
	session := &smtpSession{member: member, from: "sender@sender.test", sessionCtx: ctx, server: server}
	if err := session.Rcpt("first@receiver.test", nil); err != nil {
		t.Fatal(err)
	}
	err := session.Rcpt("cooling@receiver.test", nil)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
		t.Fatalf("cooling RCPT = %v, want 451", err)
	}
	if err := session.Rcpt("last@receiver.test", nil); err != nil {
		t.Fatal(err)
	}
	if checks != 3 || len(session.to) != 2 || session.to[1] != "last@receiver.test" {
		t.Fatalf("checks=%d accepted recipients=%v", checks, session.to)
	}
}
