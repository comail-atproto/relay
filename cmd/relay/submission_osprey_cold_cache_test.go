// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Credential lookup has no Osprey side effects. After authentication, an
// unavailable policy with no cache gives a temporary 451, not suspension.

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"

	"github.com/emersion/go-smtp"
	"github.com/prometheus/client_golang/prometheus"
)

func TestLookupAccountClass_OspreyColdCache_Returns451(t *testing.T) {
	rig := newSendAPITestRig(t)

	enforcer := relay.NewOspreyEnforcer("http://127.0.0.1:1/black-hole", &http.Client{Timeout: 50 * time.Millisecond})
	rig.h.ospreyEnforcer = enforcer
	rig.h.metrics = relay.NewMetrics(prometheus.NewRegistry())

	if _, err := rig.h.Lookup(t.Context(), rig.did); err != nil {
		t.Fatalf("pre-credential Lookup: %v", err)
	}
	_, err := rig.h.LookupAccountClass(t.Context(), rig.did)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) {
		t.Fatalf("LookupAccountClass returned %T %v, want *smtp.SMTPError", err, err)
	}
	if smtpErr.Code != 451 {
		t.Errorf("smtp code = %d, want 451 (transient — cold cache, NOT 535 'suspended')", smtpErr.Code)
	}
	if smtpErr.EnhancedCode != (smtp.EnhancedCode{4, 7, 0}) {
		t.Errorf("enhanced code = %v, want {4,7,0}", smtpErr.EnhancedCode)
	}
	if smtpErr.Message == "" || smtpErr.Message == "Account suspended" {
		t.Errorf("message = %q, want a non-suspension message (regression in the user-facing lie this fix is for)", smtpErr.Message)
	}
}
