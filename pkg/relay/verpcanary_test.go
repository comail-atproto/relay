// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestVERPCanarySendOnceUsesPublicMXAndSMTPData(t *testing.T) {
	now := time.Date(2026, 7, 26, 20, 0, 0, 0, time.UTC)
	signer := NewVERPSigner([]byte("test-verp-key-16bytes!!"))
	signer.now = func() time.Time { return now }

	var lookedUpDomain, deliveredMX, envelopeFrom, envelopeTo, message string
	canary := NewVERPCanary(VERPCanaryConfig{
		Signer: signer,
		Domain: "atmos.email",
		LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
			lookedUpDomain = domain
			return []*net.MX{{Host: "smtp.atmos.email.", Pref: 10}}, nil
		},
		DeliverSMTP: func(_ context.Context, mxHost, from, to string, data []byte) error {
			deliveredMX = mxHost
			envelopeFrom = from
			envelopeTo = to
			message = string(data)
			return nil
		},
	})

	if err := canary.SendOnce(context.Background()); err != nil {
		t.Fatalf("SendOnce: %v", err)
	}
	if lookedUpDomain != "atmos.email" {
		t.Fatalf("MX lookup domain = %q", lookedUpDomain)
	}
	if deliveredMX != "smtp.atmos.email." {
		t.Fatalf("delivered MX = %q", deliveredMX)
	}
	if envelopeFrom != "" {
		t.Fatalf("envelope sender = %q, want null reverse path", envelopeFrom)
	}
	memberHash, _, err := signer.ParseAndVerify(envelopeTo)
	if err != nil {
		t.Fatalf("canary envelope recipient is not signed: %v", err)
	}
	if memberHash != verpCanaryMarker {
		t.Fatalf("canary marker = %q, want %q", memberHash, verpCanaryMarker)
	}
	if !strings.Contains(message, "Subject: Comail VERP pipeline canary") {
		t.Fatalf("SMTP DATA missing canary subject: %q", message)
	}
}

func TestVERPCanarySendOnceFallsBackAcrossMXHosts(t *testing.T) {
	signer := NewVERPSigner([]byte("test-verp-key-16bytes!!"))
	var attempts []string
	canary := NewVERPCanary(VERPCanaryConfig{
		Signer: signer,
		Domain: "atmos.email",
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{
				{Host: "mx1.atmos.email.", Pref: 10},
				{Host: "mx2.atmos.email.", Pref: 20},
			}, nil
		},
		DeliverSMTP: func(_ context.Context, host, _, _ string, _ []byte) error {
			attempts = append(attempts, host)
			if host == "mx1.atmos.email." {
				return errors.New("first MX unavailable")
			}
			return nil
		},
	})

	if err := canary.SendOnce(context.Background()); err != nil {
		t.Fatalf("SendOnce: %v", err)
	}
	if strings.Join(attempts, ",") != "mx1.atmos.email.,mx2.atmos.email." {
		t.Fatalf("MX attempts = %v", attempts)
	}
}
