// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

type mockTXTResolver struct {
	txt map[string][]string
	err map[string]error
}

func (m *mockTXTResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if err := m.err[name]; err != nil {
		return nil, err
	}
	if records, ok := m.txt[name]; ok {
		return records, nil
	}
	return nil, &net.DNSError{Err: "no TXT", Name: name, IsNotFound: true}
}

type errorHandleResolver struct{ err error }

func (r errorHandleResolver) ResolveHandle(context.Context, string) (string, error) {
	return "", r.err
}

func (r errorHandleResolver) VerifyHandle(context.Context, string, string) error {
	return r.err
}

type mockHandleResolver struct {
	handles map[string]string
	lookups int
}

func (m *mockHandleResolver) ResolveHandle(ctx context.Context, did string) (string, error) {
	m.lookups++
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if h, ok := m.handles[did]; ok {
		return h, nil
	}
	return "", &net.DNSError{Err: "not found", IsNotFound: true}
}

func (m *mockHandleResolver) VerifyHandle(_ context.Context, handle, did string) error {
	if m.handles[did] == handle {
		return nil
	}
	return ErrProofAbsent
}

type stalledControlTXT struct{}

func (stalledControlTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if name != ControlRecordName("comail.at") {
		return nil, &net.DNSError{Name: name, IsNotFound: true}
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestSharedDomainControlTimeoutLeavesTimeForHandle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const did = "did:plc:abc"
		handles := &mockHandleResolver{handles: map[string]string{did: "comail.at"}}
		v := NewSenderVerifier(handles, stalledControlTXT{})
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		if ok, method, err := v.Verify(ctx, did, "comail.at"); err != nil || !ok || method != "handle" {
			t.Fatalf("handle fallback: verified=%v method=%q err=%v", ok, method, err)
		}

		delete(handles.handles, did)
		short, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		if ok, _, err := v.Verify(short, did, "comail.at"); ok || !errors.Is(err, ErrControlUnavailable) || short.Err() != nil {
			t.Fatalf("no alternative proof: verified=%v err=%v parent=%v", ok, err, short.Err())
		}
	})
}

func TestSharedDomainUsesCurrentControlRecordBeforeHandle(t *testing.T) {
	const did = "did:plc:abc"
	handles := &mockHandleResolver{handles: map[string]string{did: "other.example"}}
	name := ControlRecordName("comail.at")
	txt := &mockTXTResolver{txt: map[string][]string{name: {"did=" + did}}}
	v := NewSenderVerifier(handles, txt)
	if ok, method, err := v.Verify(t.Context(), did, "comail.at"); err != nil || !ok || method != "atmos-control" || handles.lookups != 0 {
		t.Fatalf("verified=%v method=%q err=%v handle lookups=%d", ok, method, err, handles.lookups)
	}
	delete(txt.txt, name)
	if ok, _, err := v.Verify(t.Context(), did, "comail.at"); err != nil || ok || handles.lookups != 1 {
		t.Fatalf("withdrawn proof: verified=%v err=%v handle lookups=%d", ok, err, handles.lookups)
	}
	handles.handles[did] = "comail.at"
	if ok, method, err := v.Verify(t.Context(), did, "comail.at"); err != nil || !ok || method != "handle" {
		t.Fatalf("handle fallback: verified=%v method=%q err=%v", ok, method, err)
	}
}

func TestVerifyHandleMatch(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{
			handles: map[string]string{
				"did:plc:abc": "example.com",
			},
		},
		txt: &mockTXTResolver{},
	}

	ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("expected domain control verified")
	}
	if method != "handle" {
		t.Errorf("method = %q, want handle", method)
	}
}

func TestVerifyHandleChangeRequiresStableFallback(t *testing.T) {
	handles := &mockHandleResolver{
		handles: map[string]string{"did:plc:abc": "example.com"},
	}
	txt := &mockTXTResolver{txt: map[string][]string{}}
	v := NewVerifier(handles, txt)

	ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil || !ok || method != "handle" {
		t.Fatalf("initial handle proof = (%v, %q, %v), want (true, handle, nil)", ok, method, err)
	}

	handles.handles["did:plc:abc"] = "new-handle.example"
	ok, _, err = v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("changed handle must stop proving control of the old domain")
	}

	txt.txt[ControlRecordName("example.com")] = []string{"did=did:plc:abc"}
	ok, method, err = v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil || !ok || method != "atmos-control" {
		t.Fatalf("stable fallback proof = (%v, %q, %v), want (true, atmos-control, nil)", ok, method, err)
	}
}

func TestVerifyHandleSubdomainRejected(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{
			handles: map[string]string{
				"did:plc:abc": "at.example.com",
			},
		},
		txt: &mockTXTResolver{},
	}

	ok, _, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("subdomain handle must NOT verify parent domain control")
	}
}

func TestVerifyDNSTXT(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{
			handles: map[string]string{
				"did:plc:abc": "unrelated.com",
			},
		},
		txt: &mockTXTResolver{
			txt: map[string][]string{
				"_atproto.example.com": {"did=did:plc:abc"},
			},
		},
	}

	ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("expected DNS TXT verification to pass")
	}
	if method != "dns-txt" {
		t.Errorf("method = %q, want dns-txt", method)
	}
}

func TestVerifyControlRecord(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{
			handles: map[string]string{"did:plc:abc": "unrelated.com"},
		},
		txt: &mockTXTResolver{
			txt: map[string][]string{
				"_atmos-control.example.com": {"did=did:plc:abc"},
			},
		},
	}

	ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("expected _atmos-control verification to pass")
	}
	if method != "atmos-control" {
		t.Errorf("method = %q, want atmos-control", method)
	}
}

func TestVerifyControlRecordWinsOverCollidedAtproto(t *testing.T) {
	// The sending DID can prove control with _atmos-control while _atproto
	// names another DID.
	v := &Verifier{
		handles: &mockHandleResolver{
			handles: map[string]string{"did:plc:member": "operator.example.com"},
		},
		txt: &mockTXTResolver{
			txt: map[string][]string{
				"_atproto.comail.at":       {"did=did:plc:otherbrand"},
				"_atmos-control.comail.at": {"did=did:plc:member"},
			},
		},
	}

	ok, method, err := v.Verify(context.Background(), "did:plc:member", "comail.at")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("expected control to verify via _atmos-control despite _atproto collision")
	}
	if method != "atmos-control" {
		t.Errorf("method = %q, want atmos-control", method)
	}
}

func TestVerifyControlRecordRejectsWrongDID(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{handles: map[string]string{}},
		txt: &mockTXTResolver{
			txt: map[string][]string{
				"_atmos-control.example.com": {"did=did:plc:somebodyelse"},
			},
		},
	}

	ok, _, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("_atmos-control naming a different DID must not verify")
	}
}

func TestVerifyControlRecordMultiValueTXT(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{handles: map[string]string{}},
		txt: &mockTXTResolver{
			txt: map[string][]string{
				"_atmos-control.example.com": {"did=did:plc:other", "  did=did:plc:abc  ", "v=spf1 -all"},
			},
		},
	}

	ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !ok || method != "atmos-control" {
		t.Errorf("expected match among multiple TXT values; got ok=%v method=%q", ok, method)
	}
}

func TestVerifyControlRecordRejectsMalformedValues(t *testing.T) {
	// Only an exact trimmed did=<did> record is proof of control.
	for _, bad := range []string{
		"xdid=did:plc:abc",      // leading junk before did=
		"did=did:plc:abc extra", // trailing junk
		"DID=did:plc:abc",       // uppercased key
		"did=did:plc:abcd",      // DID is a prefix of the record value
	} {
		v := &Verifier{
			handles: &mockHandleResolver{handles: map[string]string{}},
			txt: &mockTXTResolver{
				txt: map[string][]string{
					"_atmos-control.example.com": {bad},
				},
			},
		}
		ok, _, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			t.Errorf("malformed value %q must not verify control", bad)
		}
	}
}

func TestVerifyReturnsUnavailableWhenNoProofCanBeDetermined(t *testing.T) {
	timeout := &net.DNSError{Err: "i/o timeout", Name: ControlRecordName("example.com"), IsTimeout: true, IsTemporary: true}
	v := NewVerifier(
		errorHandleResolver{err: errors.New("PDS unavailable")},
		&mockTXTResolver{err: map[string]error{ControlRecordName("example.com"): timeout}},
	)

	ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err == nil {
		t.Fatal("Verify error = nil, want unavailable error")
	}
	if ok || method != "" {
		t.Fatalf("Verify = (%v, %q), want (false, empty method)", ok, method)
	}
	if !errors.Is(err, ErrControlUnavailable) {
		t.Fatalf("Verify error = %v, want ErrControlUnavailable", err)
	}
}

func TestVerifyTreatsNXDOMAINAsDefinitiveMissingProof(t *testing.T) {
	v := NewVerifier(
		errorHandleResolver{err: &net.DNSError{Err: "not found", IsNotFound: true}},
		&mockTXTResolver{},
	)

	ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil {
		t.Fatalf("Verify error = %v, want nil for definitively absent proof", err)
	}
	if ok || method != "" {
		t.Fatalf("Verify = (%v, %q), want (false, empty method)", ok, method)
	}
}

func TestVerifyContinuesPastUnavailableMethodWhenLaterProofPasses(t *testing.T) {
	timeout := &net.DNSError{Err: "i/o timeout", IsTimeout: true, IsTemporary: true}
	v := NewVerifier(
		errorHandleResolver{err: timeout},
		&mockTXTResolver{
			err: map[string]error{ControlRecordName("example.com"): timeout},
			txt: map[string][]string{"_atproto.example.com": {"did=did:plc:abc"}},
		},
	)

	ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil || !ok || method != "dns-txt" {
		t.Fatalf("Verify = (%v, %q, %v), want (true, dns-txt, nil)", ok, method, err)
	}
}

func TestVerifyDoesNotCachePositiveControlAcrossHandleChange(t *testing.T) {
	handles := &mockHandleResolver{handles: map[string]string{"did:plc:abc": "example.com"}}
	v := NewVerifier(handles, &mockTXTResolver{})

	if ok, _, err := v.Verify(context.Background(), "did:plc:abc", "example.com"); err != nil || !ok {
		t.Fatalf("initial Verify = (%v, %v), want controlled", ok, err)
	}
	handles.handles["did:plc:abc"] = "moved.example"
	if ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com"); err != nil || ok || method != "" {
		t.Fatalf("Verify after handle change = (%v, %q, %v), want invalid", ok, method, err)
	}
}

func TestVerifyDoesNotCachePositiveControlAcrossTXTReassignment(t *testing.T) {
	txt := &mockTXTResolver{txt: map[string][]string{ControlRecordName("example.com"): {"did=did:plc:abc"}}}
	v := NewVerifier(&mockHandleResolver{handles: map[string]string{"did:plc:abc": "other.example"}}, txt)

	if ok, _, err := v.Verify(context.Background(), "did:plc:abc", "example.com"); err != nil || !ok {
		t.Fatalf("initial Verify = (%v, %v), want controlled", ok, err)
	}
	txt.txt[ControlRecordName("example.com")] = []string{"did=did:plc:new-owner"}
	if ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com"); err != nil || ok || method != "" {
		t.Fatalf("Verify after TXT reassignment = (%v, %q, %v), want invalid", ok, method, err)
	}
}

func TestAtprotoConflictDetectsOtherDID(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{handles: map[string]string{}},
		txt: &mockTXTResolver{
			txt: map[string][]string{
				"_atproto.comail.at": {"did=did:plc:otherbrand"},
			},
		},
	}
	other, conflict := v.AtprotoConflict(context.Background(), "did:plc:member", "comail.at")
	if !conflict {
		t.Fatal("expected conflict when _atproto names a different DID")
	}
	if other != "did:plc:otherbrand" {
		t.Errorf("conflict DID = %q, want did:plc:otherbrand", other)
	}
}

func TestAtprotoConflictNoneWhenRecordNamesMember(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{handles: map[string]string{}},
		txt: &mockTXTResolver{
			txt: map[string][]string{
				"_atproto.example.com": {"did=did:plc:member"},
			},
		},
	}
	if _, conflict := v.AtprotoConflict(context.Background(), "did:plc:member", "example.com"); conflict {
		t.Error("member's own DID in _atproto must not be a conflict")
	}
}

func TestAtprotoConflictNoneWhenAbsent(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{handles: map[string]string{}},
		txt:     &mockTXTResolver{},
	}
	if _, conflict := v.AtprotoConflict(context.Background(), "did:plc:member", "example.com"); conflict {
		t.Error("absent _atproto must not report a conflict")
	}
}

func TestVerifyHandleStillWinsFirst(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{
			handles: map[string]string{"did:plc:abc": "example.com"},
		},
		txt: &mockTXTResolver{
			txt: map[string][]string{
				"_atmos-control.example.com": {"did=did:plc:abc"},
			},
		},
	}

	ok, method, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !ok || method != "handle" {
		t.Errorf("expected handle match to win; got ok=%v method=%q", ok, method)
	}
}

func TestVerifyNoControl(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{
			handles: map[string]string{
				"did:plc:abc": "other.com",
			},
		},
		txt: &mockTXTResolver{},
	}

	ok, _, err := v.Verify(context.Background(), "did:plc:abc", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("expected no domain control")
	}
}

func TestVerifyRejectsConflictingAtprotoRecords(t *testing.T) {
	for _, records := range [][]string{
		{"did=did:plc:abc", "did=did:plc:other"},
		{"did=did:plc:other", "did=did:plc:abc"},
	} {
		v := NewVerifier(&mockHandleResolver{}, &mockTXTResolver{txt: map[string][]string{
			"_atproto.example.com": records,
		}})
		ok, method, err := v.Verify(t.Context(), "did:plc:abc", "example.com")
		if ok || method != "" || err != nil {
			t.Fatalf("Verify with %v = (%v, %q, %v), want no proof", records, ok, method, err)
		}
	}
}

func TestVerifyHandleResolutionError(t *testing.T) {
	v := &Verifier{
		handles: &mockHandleResolver{handles: map[string]string{}},
		txt:     &mockTXTResolver{},
	}

	ok, _, err := v.Verify(context.Background(), "did:plc:unknown", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("expected no control for unknown DID")
	}
}

type slowControlTXT struct {
	claim   string
	atproto string
}

func (s slowControlTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if name == "_atproto.comail.at" && s.atproto != "" {
		return []string{"did=" + s.atproto}, nil
	}
	if name != ControlRecordName("comail.at") {
		return nil, &net.DNSError{Name: name, IsNotFound: true}
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(3 * time.Second):
		return []string{"did=" + s.claim}, nil
	}
}

func TestSharedDomainSlowControlIsOnlyProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		v := NewSenderVerifier(&mockHandleResolver{}, slowControlTXT{claim: "did:plc:abc"})
		if ok, method, err := v.Verify(ctx, "did:plc:abc", "comail.at"); !ok || method != "atmos-control" || err != nil || ctx.Err() != nil {
			t.Fatalf("slow control proof: verified=%v method=%q err=%v parent=%v", ok, method, err, ctx.Err())
		}
	})
}

func TestSharedDomainSlowLookupUsesOriginalDeadline(t *testing.T) {
	for _, claim := range []string{"did:plc:abc", "did:plc:other"} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			v := NewSenderVerifier(&mockHandleResolver{}, slowControlTXT{claim: claim})
			ok, _, err := v.Verify(ctx, "did:plc:abc", "comail.at")
			if err != nil || ok != (claim == "did:plc:abc") {
				t.Fatalf("claim=%s verified=%v err=%v", claim, ok, err)
			}
		})
	}
}

func TestSharedDomainConsoleUsesControlBeforeAtproto(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const did = "did:plc:abc"
		handles := &mockHandleResolver{}
		v := NewVerifier(handles, slowControlTXT{claim: did, atproto: did})
		if ok, method, err := v.Verify(t.Context(), did, "comail.at"); !ok || method != "atmos-control" || err != nil {
			t.Fatalf("both proofs valid: verified=%v method=%q err=%v", ok, method, err)
		}
		if handles.lookups != 0 {
			t.Fatal("the console waited for a handle despite valid domain control")
		}
	})
}
