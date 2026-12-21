// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admincontrol"
	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type operatorHealthDNS map[string][]string

func (operatorHealthDNS) LookupMX(context.Context, string) ([]*net.MX, error) { return nil, nil }

func (d operatorHealthDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	return d[name], nil
}

func TestOperatorSendingHealthReportsSMTPDNSWithoutBlockingHTTP(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	ctx := t.Context()
	member, err := rig.h.Lookup(ctx, rig.did)
	if err != nil {
		t.Fatal(err)
	}
	keys := member.Domains[0].DKIMKeys
	records := operatorHealthDNS{
		keys.RSASelectorName() + "._domainkey." + rig.domain: {keys.RSADNSRecord()},
		keys.EdSelectorName() + "._domainkey." + rig.domain:  {keys.EdDNSRecord()},
	}
	rig.h.smtpDNSGate = relay.NewDNSGate(relay.DNSGateConfig{Verifier: dns.NewVerifier(records)})
	runtime := admincontrol.NewRuntime(admincontrol.RuntimeOptions{Store: rig.store, SendingGates: rig.h.operatorSendingGates})
	health, err := runtime.GetMemberSendingHealth(ctx, rig.did)
	if err != nil {
		t.Fatal(err)
	}
	domain := health.Domains[rig.domain]
	if !domain.CanSend {
		t.Fatalf("missing SMTP SPF should leave HTTP sending available: %+v", domain)
	}
	reported := false
	for _, gate := range domain.Gates {
		reported = reported || (gate.Code == "smtp_dns_verification_failed" && !gate.Blocks)
	}
	if !reported {
		t.Fatalf("missing SPF was not reported as an SMTP-only block: %+v", domain.Gates)
	}

	records[rig.domain] = []string{"v=spf1 -all"}
	health, err = runtime.GetMemberSendingHealth(ctx, rig.did)
	if err != nil {
		t.Fatal(err)
	}
	if domain := health.Domains[rig.domain]; !domain.CanSend {
		t.Fatalf("valid SPF and DKIM should allow sending without MX or DMARC: %+v", domain)
	}
	for _, gate := range health.Domains[rig.domain].Gates {
		if gate.Code == "smtp_dns_verification_failed" {
			t.Fatalf("SMTP DNS gate remained after SPF was added: %+v", gate)
		}
	}
}

func TestOperatorSendingActivityExcludesFailedPDSBinding(t *testing.T) {
	rig := newPDSParallelRig(t)
	ctx := t.Context()
	member := lookupAuthMember(t, rig.sendAPITestRig)
	const recipient = "bob@example.test"
	from := "alice@" + rig.domain
	accounting := &pdsAccounting{
		actor: rig.did, operation: "missing-charge",
		entries: map[string]relaystore.PDSAccountingEntry{recipient: {State: "charged"}},
	}
	outcomes, err := rig.h.acceptWithDelivery(ctx, member, from, []string{recipient}, []byte(minimalRFC5322(rig.domain)), false,
		func(context.Context, *relay.QueueEntry) (bool, error) {
			t.Error("delivery started after binding failed")
			return false, nil
		}, accounting)
	if err != nil || len(outcomes) != 1 || !errors.Is(outcomes[0].Err, relaystore.ErrPDSAccountingUnavailable) {
		t.Fatalf("submission = %+v, %v; want binding failure", outcomes, err)
	}
	activity, err := rig.store.GetSendingActivity(ctx, rig.did, rig.domain, time.Now().Add(-time.Hour))
	if err != nil || activity.Accepted != 0 || activity.LastOutcome != "" {
		t.Fatalf("activity = %+v, %v; want no accepted message", activity, err)
	}
}
