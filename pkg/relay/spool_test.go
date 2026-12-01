// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSpoolWriteAndLoad(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	entry := &QueueEntry{
		ID:           42,
		From:         "bounces+abc+def@atmos.email",
		To:           NewRecipientFromEmail("user@example.com"),
		Data:         []byte("Subject: test\r\n\r\nHello"),
		MemberDID:    "did:plc:test123",
		SenderDomain: "sender.example",
	}

	if err := sp.Write(entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	// File should exist
	path := filepath.Join(dir, "42.msg")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("spool file missing: %v", err)
	}

	// Load all entries
	entries, err := sp.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("LoadAll returned %d entries, want 1", len(entries))
	}

	got := entries[0]
	if got.ID != 42 {
		t.Errorf("ID = %d, want 42", got.ID)
	}
	if got.From != "bounces+abc+def@atmos.email" {
		t.Errorf("From = %q, want bounces+abc+def@atmos.email", got.From)
	}
	if got.To.Email != "user@example.com" {
		t.Errorf("To = %q, want user@example.com", got.To.Email)
	}
	if string(got.Data) != "Subject: test\r\n\r\nHello" {
		t.Errorf("Data = %q, want message body", string(got.Data))
	}
	if got.MemberDID != "did:plc:test123" {
		t.Errorf("MemberDID = %q, want did:plc:test123", got.MemberDID)
	}
	if got.SenderDomain != "sender.example" {
		t.Errorf("SenderDomain = %q, want sender.example", got.SenderDomain)
	}
}

func TestSpoolRemove(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	entry := &QueueEntry{ID: 7, From: "a@b.com", To: NewRecipientFromEmail("c@d.com"), Data: []byte("hi"), MemberDID: "did:plc:x"}
	sp.Write(entry)

	if err := sp.Remove(7); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	// File should be gone
	path := filepath.Join(dir, "7.msg")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("spool file should be removed, got err=%v", err)
	}

	// LoadAll should return empty
	entries, _ := sp.LoadAll()
	if len(entries) != 0 {
		t.Errorf("LoadAll after remove = %d, want 0", len(entries))
	}
}

func TestSpoolRemoveNonexistent(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	// Should not error on missing file
	if err := sp.Remove(999); err != nil {
		t.Fatalf("Remove nonexistent should not error: %v", err)
	}
}

func TestSpoolLoadAllEmpty(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	entries, err := sp.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll empty: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("LoadAll empty = %d, want 0", len(entries))
	}
}

func TestSpoolLoadAllSkipsCorrupt(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	// Write a valid entry
	sp.Write(&QueueEntry{ID: 1, From: "a@b.com", To: NewRecipientFromEmail("c@d.com"), Data: []byte("ok"), MemberDID: "did:plc:a"})

	// Write corrupt data
	os.WriteFile(filepath.Join(dir, "2.msg"), []byte("not json{{{"), 0600)

	// Should load valid entry and skip corrupt one
	entries, err := sp.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("LoadAll = %d, want 1 (skip corrupt)", len(entries))
	}
	if entries[0].ID != 1 {
		t.Errorf("entry ID = %d, want 1", entries[0].ID)
	}
}

func TestSpoolMultipleEntries(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	for i := int64(1); i <= 5; i++ {
		sp.Write(&QueueEntry{ID: i, From: "a@b.com", To: NewRecipientFromEmail("c@d.com"), Data: []byte("msg"), MemberDID: "did:plc:x"})
	}

	entries, err := sp.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(entries) != 5 {
		t.Errorf("LoadAll = %d, want 5", len(entries))
	}

	// Remove middle entry
	sp.Remove(3)
	entries, _ = sp.LoadAll()
	if len(entries) != 4 {
		t.Errorf("after remove = %d, want 4", len(entries))
	}
}

// TestSpoolLoadAll_LegacyBareStringFormat pins the on-disk contract for
// production spool files written BEFORE the Recipient seam landed. Those
// files have a bare-string "to" field. This test writes the literal bytes
// seen on prod disk and asserts LoadAll decodes them correctly — catching
// any regression where someone changes the JSON tag, the field name, or
// the spoolEntry shape in a way that breaks live spool replay.
func TestSpoolLoadAll_LegacyBareStringFormat(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	// Literal bytes representing what a pre-Recipient binary would have
	// written. Note: bare-string "to", no DID anywhere.
	legacy := []byte(`{"id":99,"from":"bounces+a+b@atmos.email","to":"user@example.com","data":"U3ViamVjdDogdGVzdA==","member_did":"did:plc:legacy"}`)
	if err := os.WriteFile(filepath.Join(dir, "99.msg"), legacy, 0600); err != nil {
		t.Fatalf("write legacy file: %v", err)
	}

	entries, err := sp.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("LoadAll returned %d entries, want 1", len(entries))
	}

	got := entries[0]
	if got.ID != 99 {
		t.Errorf("ID = %d, want 99", got.ID)
	}
	if got.From != "bounces+a+b@atmos.email" {
		t.Errorf("From = %q, want bounces+a+b@atmos.email", got.From)
	}
	if got.To.Email != "user@example.com" {
		t.Errorf("To.Email = %q, want user@example.com", got.To.Email)
	}
	if got.To.DID != "" {
		t.Errorf("To.DID = %q, want empty (legacy file has no DID)", got.To.DID)
	}
	if got.MemberDID != "did:plc:legacy" {
		t.Errorf("MemberDID = %q, want did:plc:legacy", got.MemberDID)
	}
}
