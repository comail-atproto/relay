// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import "testing"

func TestInboxSendingPausesAreSeparateAndAudited(t *testing.T) {
	store := testStoreWithPIIKey(t)
	ctx := t.Context()
	const account = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	const operator = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	insertTestMemberWithDomain(t, store, operator, "comail.at")

	set := func(did string, paused bool, reason string) InboxSendingPause {
		t.Helper()
		state, err := store.SetInboxSendingPause(ctx, did, paused, reason, operator)
		if err != nil || state.Paused != paused || state.ChangedAt.IsZero() {
			t.Fatalf("set pause for %q: state=%+v error=%v", did, state, err)
		}
		return state
	}
	global := set("", true, "Launch incident")
	set(account, true, "Review this mailbox")
	if repeated := set("", true, "Request replay"); repeated != global {
		t.Fatalf("replay changed the global pause: %+v", repeated)
	}
	if err := store.UnpauseDomain(ctx, "comail.at"); err != nil {
		t.Fatal(err)
	}
	if held, err := store.InboxSendingPaused(ctx, "", "comail.at"); err != nil || !held {
		t.Fatalf("domain unpause changed the emergency hold: %v %v", held, err)
	}
	if err := store.PauseDomain(ctx, "comail.at", "reputation limit"); err != nil {
		t.Fatal(err)
	}
	set("", false, "Incident contained")
	if _, reason, paused, err := store.GetDomainPauseInfo(ctx, "comail.at"); err != nil || !paused || reason != "reputation limit" {
		t.Fatalf("emergency resume changed reputation pause: %q %v %v", reason, paused, err)
	}
	if held, err := store.InboxSendingPaused(ctx, account, "personal.example"); err != nil || !held {
		t.Fatalf("account pause did not hold an alias: %v %v", held, err)
	}
	if held, err := store.InboxSendingPaused(ctx, operator, "comail.at"); err != nil || held {
		t.Fatalf("account pause affected another sender: %v %v", held, err)
	}
	if member, err := store.GetMember(ctx, account); err != nil || member != nil {
		t.Fatalf("Inbox-only pause created a Relay account: %+v %v", member, err)
	}
	actions, err := store.ListOperatorActions(ctx, 10)
	if err != nil || len(actions) != 3 || actions[0].Actor != operator ||
		actions[0].ActorSource != "atproto" || actions[0].Action != "inbox_sending.resume" ||
		actions[0].Target != "comail.at" || actions[0].Detail != "Incident contained" ||
		actions[1].Target != account || actions[1].Action != "inbox_sending.pause" {
		t.Fatalf("audit actions=%+v error=%v", actions, err)
	}
}

func TestInboxSendingPauseRollsBackWhenAuditFails(t *testing.T) {
	store := testStore(t)
	ctx := t.Context()
	if _, err := store.db.Exec(`CREATE TRIGGER reject_pause_audit
		BEFORE INSERT ON operator_action_audit WHEN NEW.action = 'inbox_sending.pause'
		BEGIN SELECT RAISE(ABORT, 'test audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetInboxSendingPause(ctx, "", true, "Launch incident", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"); err == nil {
		t.Fatal("pause unexpectedly succeeded without an audit")
	}
	if state, err := store.GetInboxSendingPause(ctx, ""); err != nil || state.Paused || !state.ChangedAt.IsZero() {
		t.Fatalf("failed audit left a partial hold: state=%+v error=%v", state, err)
	}
}
