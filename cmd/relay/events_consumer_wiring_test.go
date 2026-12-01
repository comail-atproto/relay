// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestOspreyEventConsumerOptionsOmitDisabledEnforcer(t *testing.T) {
	if got := len(ospreyEventConsumerOptions(nil, nil, nil)); got != 2 {
		t.Fatalf("options with Kafka enabled and Osprey disabled = %d, want metrics+notifier only", got)
	}

	enforcer := relay.NewOspreyEnforcer("https://osprey.example", nil)
	if got := len(ospreyEventConsumerOptions(nil, nil, enforcer)); got != 3 {
		t.Fatalf("options with Osprey enabled = %d, want projector included", got)
	}
}
