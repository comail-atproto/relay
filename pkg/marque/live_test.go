// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package marque

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

// Run read-only checks with -tags=live and an explicitly selected owner/domain.
func liveMarqueClient(t *testing.T) (*Client, string, string) {
	t.Helper()
	did, domain := os.Getenv("MARQUE_LIVE_DID"), os.Getenv("MARQUE_LIVE_DOMAIN")
	if did == "" || domain == "" {
		t.Skip("set MARQUE_LIVE_DID and MARQUE_LIVE_DOMAIN to select a live fixture")
	}
	return NewClient(&http.Client{Timeout: 5 * time.Second}, "", 3*time.Second), did, domain
}

func TestDetectMarqueDomain_Live(t *testing.T) {
	c, did, domain := liveMarqueClient(t)
	res, err := c.DetectMarqueDomain(context.Background(), did, "", domain)
	if err != nil || !res.Detected || res.Record == nil || res.Record.Status != "active" {
		t.Fatalf("live active-domain detection failed: %v", err)
	}
}

// A failed record read must never authorize replacing the existing DNS record.
func TestListDNSRecords_Live(t *testing.T) {
	c, did, domain := liveMarqueClient(t)
	set, cid, found, err := c.ListDNSRecords(context.Background(), did, "", domain)
	if err != nil || !found || set == nil || set.Type != "at.marque.dns" || set.Domain != domain || cid == "" || len(set.Records) == 0 {
		t.Fatalf("live DNS record contract failed: %v", err)
	}
	for i, record := range set.Records {
		if record.Name == "" || record.RecordType == "" {
			t.Errorf("record[%d] missing a required field", i)
		}
	}
}

func TestHasComailDKIM_Live(t *testing.T) {
	c, did, domain := liveMarqueClient(t)
	selector := os.Getenv("MARQUE_LIVE_DKIM_SELECTOR")
	if selector == "" {
		t.Skip("set MARQUE_LIVE_DKIM_SELECTOR to test an existing key")
	}
	set, _, found, err := c.ListDNSRecords(context.Background(), did, "", domain)
	if err != nil || !found {
		t.Fatalf("live DNS read failed: %v", err)
	}
	if !HasComailDKIM(set, selector) || HasComailDKIM(set, "completely-different-selector-12345") {
		t.Fatal("DKIM selector matching failed")
	}
}

func TestListDNSRecords_LiveAbsence(t *testing.T) {
	c, did, _ := liveMarqueClient(t)
	_, _, found, err := c.ListDNSRecords(context.Background(), did, "", "no-such-domain-should-404.example")
	if err != nil || found {
		t.Fatalf("live absent record: found=%v err=%v", found, err)
	}
}
