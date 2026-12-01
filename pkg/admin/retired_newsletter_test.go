// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestQueuedNewsletterWelcomeIsAcknowledgedWithoutSending(t *testing.T) {
	_, store := testAdminAPI(t)
	api := New(store, "test-admin-token", "atmos.email")
	captured := &capturedSend{}
	api.SetOpMailer(relay.NewOpMailer(relay.OpMailContext{RelayDomain: "atmos.email"}, nil, captured.send), "", "")
	if err := api.DeliverNotification(context.Background(), relaystore.Notification{Kind: relaystore.NotificationKindNewsletterWelcome, Recipient: "member@example.test", Payload: map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if len(captured.lastData) != 0 {
		t.Fatal("retired newsletter welcome was sent")
	}
	api.SetOpMailer(nil, "", "")
	if err := api.DeliverNotification(context.Background(), relaystore.Notification{Kind: relaystore.NotificationKindNewsletterWelcome}); err != nil {
		t.Fatal("retired welcome should not require mail configuration:", err)
	}
}
