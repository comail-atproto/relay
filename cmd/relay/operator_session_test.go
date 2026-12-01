// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestOperatorSessionAuthDoesNotUseMemberSigningKey(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "operator.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	issuer, verifier, err := loadOperatorSessionAuth(&RelayConfig{OperatorSessionKeyFile: path})
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := issuer.Issue("did:plc:operator", "", "", "browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(ticket, "browser", sessions.FlowOperator); err != nil {
		t.Fatal(err)
	}
	member, err := sessions.NewIssuer([]byte("synthetic-member-key-000000000000"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := member.Issue("did:plc:operator", "", "", "browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(forged, "browser", sessions.FlowOperator); err == nil {
		t.Fatal("member key can mint operator session")
	}
	if _, _, err := loadOperatorSessionAuth(&RelayConfig{OperatorSessionKeyFile: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("missing operator key accepted")
	}
}
