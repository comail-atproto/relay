// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func eventsWithKey(rig *sendAPITestRig, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/v1/events?did="+rig.did, nil)
	req.Header.Set("Authorization", "Bearer "+key)
	rec := httptest.NewRecorder()
	rig.h.HandleEventsAPI(rec, req)
	return rec
}

// Relay remembers a key that signed in recently so it can skip bcrypt. A key
// revoked in the store must still stop on the very next request to /v1/send
// and /v1/events, with nothing else changed.
func TestRememberedKeyStopsAtOnceWhenRevoked(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	const doomed = "remembered-then-revoked-key-00000"
	const kept = "remembered-and-kept-key-000000000"
	id := seedAPIKey(t, rig, "doomed", "", doomed)
	seedAPIKey(t, rig, "kept", "", kept)
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`

	for range 2 {
		if rec := sendWithKey(rig, doomed, body); rec.Code != http.StatusOK {
			t.Fatalf("send before revocation: status=%d body=%q", rec.Code, rec.Body.String())
		}
		if rec := eventsWithKey(rig, doomed); rec.Code != http.StatusOK {
			t.Fatalf("events before revocation: status=%d body=%q", rec.Code, rec.Body.String())
		}
	}
	if err := relaystoretest.RevokeAPIKey(t.Context(), rig.store, rig.did, id); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if rec := sendWithKey(rig, doomed, body); rec.Code != http.StatusUnauthorized {
		t.Fatalf("send after revocation: status=%d, want 401; body=%q", rec.Code, rec.Body.String())
	}
	if rec := eventsWithKey(rig, doomed); rec.Code != http.StatusUnauthorized {
		t.Fatalf("events after revocation: status=%d, want 401; body=%q", rec.Code, rec.Body.String())
	}
	if rec := sendWithKey(rig, kept, body); rec.Code != http.StatusOK {
		t.Fatalf("the member's other key stopped working: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

// Rotating a key revokes the old one and adds a new one. The old key stops
// at once even though it signed in moments before, and the new key works.
func TestRememberedKeyRotation(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	const old = "rotation-old-key-plaintext-000000"
	const fresh = "rotation-new-key-plaintext-000000"
	oldID := seedAPIKey(t, rig, "old", rig.domain, old)
	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	if rec := sendWithKey(rig, old, body); rec.Code != http.StatusOK {
		t.Fatalf("send before rotation: status=%d body=%q", rec.Code, rec.Body.String())
	}
	if err := relaystoretest.RevokeAPIKey(t.Context(), rig.store, rig.did, oldID); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	seedAPIKey(t, rig, "new", rig.domain, fresh)
	if rec := sendWithKey(rig, old, body); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old key after rotation: status=%d, want 401; body=%q", rec.Code, rec.Body.String())
	}
	if rec := sendWithKey(rig, fresh, body); rec.Code != http.StatusOK {
		t.Fatalf("new key after rotation: status=%d body=%q", rec.Code, rec.Body.String())
	}
}
