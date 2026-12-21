// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestWebhookDeliveryListCapsErrorWhileDetailPreservesIt(t *testing.T) {
	delivery := &relaystore.WebhookDelivery{LastError: strings.Repeat("🦀", 201)}
	if got := deliveryDTOList(delivery).LastError; got != strings.Repeat("🦀", 199)+"…" {
		t.Fatalf("list error = %q", got)
	}
	if got := deliveryDTO(delivery, true).LastError; got != delivery.LastError {
		t.Fatalf("detail error = %q, want full error", got)
	}
}
