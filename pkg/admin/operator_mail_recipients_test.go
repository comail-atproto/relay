// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestFireFBLComplaint_CategoryRecipient(t *testing.T) {
	_, store := testAdminAPI(t)
	api := New(store, "test-admin-token", "atmos.email")
	api.SetOpMailer(nil, "operator@example.org", "")
	api.SetOperatorMailRecipients(relay.OperatorMailRecipients{"fbl": "abuse@example.org"})
	api.FireFBLComplaint(context.Background(), "did:plc:fbltest1111111111111aaab", "member.example.com", "gmail.com", "abuse", "gmail")
	notifications, err := store.ClaimPendingNotifications(context.Background(), time.Now().UTC().Unix(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(notifications) != 1 || notifications[0].Recipient != "abuse@example.org" {
		t.Fatalf("notifications = %+v", notifications)
	}
}
