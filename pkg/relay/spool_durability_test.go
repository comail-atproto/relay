// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSpoolWrite_FsyncFile pins that Write leaves no .tmp file behind
// and that the resulting message file is durable. We can't actually
// observe fsync from userspace; the durable path is exercised by
// dispatching a write and confirming a clean filesystem state — if
// the implementation regresses to plain WriteFile + Rename, the test
// still passes (fsync is invisible to readers), but the supporting
// invariants below — no leftover .tmp, file is readable — guard the
// observable contract.
func TestSpoolWrite_NoTmpResidue(t *testing.T) {
	dir := t.TempDir()
	s := NewSpool(dir)
	if err := s.Write(&QueueEntry{ID: 42, From: "a@b", To: NewRecipientFromEmail("c@d"), Data: []byte("hi")}); err != nil {
		t.Fatalf("Write: %v", err)
	}

	// .msg file present
	if _, err := os.Stat(filepath.Join(dir, "42.msg")); err != nil {
		t.Errorf(".msg file missing: %v", err)
	}
	// no .tmp residue
	matches, _ := filepath.Glob(filepath.Join(dir, "*.tmp"))
	if len(matches) != 0 {
		t.Errorf("leftover .tmp files: %v", matches)
	}
}

// TestSpoolWrite_TmpRemovedOnRenameFailure verifies that if the
// rename fails (because the target path is a directory), the .tmp
// file is cleaned up rather than left behind to confuse future
// LoadAll scans.
func TestSpoolWrite_TmpRemovedOnRenameFailure(t *testing.T) {
	dir := t.TempDir()
	// Pre-create a *directory* at the target path so rename will fail.
	if err := os.Mkdir(filepath.Join(dir, "1.msg"), 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	s := NewSpool(dir)
	err := s.Write(&QueueEntry{ID: 1, From: "a@b", To: NewRecipientFromEmail("c@d"), Data: []byte("hi")})
	if err == nil {
		t.Fatal("expected error from rename onto directory")
	}
	// .tmp must not survive the failure.
	if _, err := os.Stat(filepath.Join(dir, "1.msg.tmp")); !os.IsNotExist(err) {
		t.Errorf("leftover .tmp after failed rename: stat err=%v", err)
	}
}

// TestSpoolExists reflects the contract used by the orphan
// reconciliation janitor: only present files report true.
func TestSpoolExists(t *testing.T) {
	dir := t.TempDir()
	s := NewSpool(dir)
	if s.Exists(99) {
		t.Error("Exists(99) returned true on empty spool")
	}
	if err := s.Write(&QueueEntry{ID: 99, From: "a@b", To: NewRecipientFromEmail("c@d"), Data: []byte("x")}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !s.Exists(99) {
		t.Error("Exists(99) returned false after Write")
	}
	if err := s.Remove(99); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if s.Exists(99) {
		t.Error("Exists(99) returned true after Remove")
	}
}

// TestSpoolRemove_IdempotentOnMissing — the janitor calls Remove on
// completion paths; missing-file is not an error.
func TestSpoolRemove_IdempotentOnMissing(t *testing.T) {
	dir := t.TempDir()
	s := NewSpool(dir)
	if err := s.Remove(123); err != nil {
		t.Errorf("Remove on missing returned error: %v", err)
	}
}

// TestSpoolWriteRoundTrip confirms the data we wrote is what LoadAll
// returns. Existing tests do this for the legacy code path; the
// fsync rewrite must preserve byte-for-byte fidelity.
func TestSpoolWriteRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := NewSpool(dir)
	want := &QueueEntry{ID: 7, From: "from@x", To: NewRecipientFromEmail("to@y"), Data: []byte("hello world"), MemberDID: "did:plc:test", Attempts: 2}
	if err := s.Write(want); err != nil {
		t.Fatalf("Write: %v", err)
	}
	loaded, err := s.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("LoadAll returned %d entries, want 1", len(loaded))
	}
	got := loaded[0]
	if got.ID != want.ID || got.From != want.From || got.To != want.To ||
		string(got.Data) != string(want.Data) || got.MemberDID != want.MemberDID || got.Attempts != want.Attempts {
		t.Errorf("round-trip mismatch:\n  got=  %+v\n  want= %+v", got, want)
	}
}
