// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
	"time"
)

func TestDomainWarming_AccountRejectionLeavesDomainBudget(t *testing.T) {
	rl := newDomainRL(t)
	at := time.Date(2020, 1, 1, 23, 59, 59, 0, time.UTC)
	const did, domain = "did:plc:rollback", "d.example"
	if err := rl.CheckBatchAndRecordSend(t.Context(), did, domain, 4, 10, 100, 3, 100, at); err == nil {
		t.Fatal("account hourly limit allowed an oversized batch")
	}
	if err := rl.CheckBatchAndRecordSend(t.Context(), did, domain, 10, 10, 100, 10, 100, at); err != nil {
		t.Fatalf("rejected batch consumed domain or account budget: %v", err)
	}
	if err := rl.CheckBatchAndRecordSend(t.Context(), did, domain, 1, 10, 100, 10, 100, at); err == nil {
		t.Fatal("accepted more than the exact hourly budget")
	}
	// The next UTC hour and day select fresh windows.
	if err := rl.CheckBatchAndRecordSend(t.Context(), did, domain, 10, 10, 10, 10, 10, at.Add(time.Second)); err != nil {
		t.Fatalf("new UTC windows did not restore budget: %v", err)
	}
}
