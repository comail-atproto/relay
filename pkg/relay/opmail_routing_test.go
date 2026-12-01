// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import "testing"

func TestOnlyVerificationRoutesViaTransport(t *testing.T) {
	// Unverified-recipient kinds route off-relay via the transport.
	for _, k := range []OpMailKind{OpMailEmailVerification, OpMailSignupVerification} {
		if !kindRoutesViaTransport(k) {
			t.Errorf("%s (unverified recipient) should route via transport", k)
		}
	}
	// Verified-recipient kinds ride the warmed relay IP, NOT the transport.
	for _, k := range []OpMailKind{
		OpMailMemberWelcome, OpMailKeyRegenerated,
		OpMailDeletionScheduled, OpMailDeletionReminder, OpMailDeletionExecuted,
	} {
		if kindRoutesViaTransport(k) {
			t.Errorf("%s (verified recipient) must NOT route via transport (warmed relay IP)", k)
		}
	}
	// Operator-internal kinds never route via transport.
	if kindRoutesViaTransport(OpMailOperatorPing) {
		t.Error("operator-ping must never route via transport")
	}
}
