// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestStagingSignupMailNeedsNoOperatorKeys(t *testing.T) {
	var captured []byte
	catcher := func(_ relay.OpMailContext, envelope relay.OpMailEnvelope, data []byte) error {
		captured = append([]byte(nil), data...)
		return nil
	}
	signer, sender := operatorMailDelivery(true, "example.test", nil, nil, catcher)
	if signer != nil || sender == nil {
		t.Fatal("staging mail requires production DKIM keys or lacks the local catcher")
	}
	mailer := relay.NewOpMailer(relay.OpMailContext{RelayDomain: "example.test"}, signer, sender)
	_, err := mailer.SendSignupVerification(relay.OpMailContext{RelayDomain: "example.test"}, "signup-fixture@example.test", relay.SignupVerificationData{VerifyURL: "https://builders.stage.test/verify-email?did=did:plc:aaaaaaaaaaaaaaaas75hjk3n&token=synthetic-private-verification"})
	if err != nil || !bytes.Contains(captured, []byte("Verify your comail account")) {
		t.Fatal("staging verification did not reach the catcher")
	}
	if bytes.Contains(captured, []byte("DKIM-Signature:")) {
		t.Fatal("staging capture pretended to provide production signing")
	}
}

func TestProductionSignupMailStillRequiresOperatorKeys(t *testing.T) {
	called := false
	catcher := func(_ relay.OpMailContext, _ relay.OpMailEnvelope, _ []byte) error { called = true; return nil }
	_, sender := operatorMailDelivery(false, "example.test", nil, nil, catcher)
	if sender != nil || called {
		t.Fatal("production bypassed its operator signing requirement")
	}
}

func TestStagingSignupConsoleAdmissionRequiresIdentity(t *testing.T) {
	if !stagingSignupConsoleAdmission(context.Background(), "did:plc:aaaaaaaaaaaaaaaas75hjk3n") {
		t.Fatal("fixture identity was denied console access")
	}
	if stagingSignupConsoleAdmission(context.Background(), "") {
		t.Fatal("empty identity was admitted")
	}
}
