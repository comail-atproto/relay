package authresults

import "testing"

func TestParse_Gmail(t *testing.T) {
	header := "mx.google.com;\r\n" +
		"       dkim=pass header.i=@example.com header.s=2026 header.b=abc123;\r\n" +
		"       spf=pass (google.com: domain of member@example.com designates 203.0.113.77 as permitted sender) smtp.mailfrom=member@example.com;\r\n" +
		"       dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=example.com"
	got := Parse(header)
	if got.AuthServID != "mx.google.com" {
		t.Errorf("AuthServID = %q, want mx.google.com", got.AuthServID)
	}
	if got.DKIM != "pass" {
		t.Errorf("DKIM = %q, want pass", got.DKIM)
	}
	if got.SPF != "pass" {
		t.Errorf("SPF = %q, want pass", got.SPF)
	}
	if got.DMARC != "pass" {
		t.Errorf("DMARC = %q, want pass", got.DMARC)
	}
	if !got.Passes() {
		t.Errorf("Passes() = false, want true")
	}
}

func TestParse_Outlook(t *testing.T) {
	header := "spf=pass (sender IP is 203.0.113.77) smtp.mailfrom=example.com; dkim=pass (signature was verified) header.d=example.com;dmarc=pass action=none header.from=example.com;compauth=pass reason=100"
	got := Parse(header)
	if got.DKIM != "pass" {
		t.Errorf("DKIM = %q, want pass", got.DKIM)
	}
	if got.SPF != "pass" {
		t.Errorf("SPF = %q, want pass", got.SPF)
	}
	if got.DMARC != "pass" {
		t.Errorf("DMARC = %q, want pass", got.DMARC)
	}
}

func TestParse_Proton(t *testing.T) {
	header := "mail.protonmail.ch; dkim=pass (Good signature) header.d=example.com header.s=2026 header.b=xyz; dmarc=pass (policy=none) header.from=example.com; spf=pass smtp.mailfrom=member@example.com"
	got := Parse(header)
	if got.AuthServID != "mail.protonmail.ch" {
		t.Errorf("AuthServID = %q", got.AuthServID)
	}
	if !got.Passes() {
		t.Errorf("Passes() = false; got %+v", got)
	}
}

func TestParse_Yahoo(t *testing.T) {
	header := "atlas.yahoo.com;\r\n dkim=pass header.i=@example.com header.s=2026;\r\n spf=pass smtp.mailfrom=example.com;\r\n dmarc=pass(p=NONE) header.from=example.com"
	got := Parse(header)
	if got.DKIM != "pass" || got.SPF != "pass" || got.DMARC != "pass" {
		t.Errorf("expected all pass; got %+v", got)
	}
}

func TestParse_Fastmail(t *testing.T) {
	header := "mx2.messagingengine.com; arc=none (no signatures found); dkim=pass (2048-bit rsa key sha256) header.d=example.com header.i=@example.com header.b=abc header.a=rsa-sha256 header.s=2026; dmarc=pass policy.published-domain-policy=none policy.applied-disposition=none policy.evaluated-disposition=none policy.policy-from=p header.from=example.com; iprev=pass smtp.remote-ip=203.0.113.77 (relay.example.com); spf=pass smtp.mailfrom=member@example.com smtp.helo=relay"
	got := Parse(header)
	if got.DKIM != "pass" {
		t.Errorf("DKIM = %q, want pass", got.DKIM)
	}
	if got.SPF != "pass" {
		t.Errorf("SPF = %q, want pass", got.SPF)
	}
	if got.DMARC != "pass" {
		t.Errorf("DMARC = %q, want pass", got.DMARC)
	}
}

func TestParse_DKIMFail(t *testing.T) {
	header := "mx.google.com; dkim=fail reason=\"signature verification failed\" header.i=@example.com; spf=pass smtp.mailfrom=example.com; dmarc=fail header.from=example.com"
	got := Parse(header)
	if got.DKIM != "fail" {
		t.Errorf("DKIM = %q, want fail", got.DKIM)
	}
	if got.DMARC != "fail" {
		t.Errorf("DMARC = %q, want fail", got.DMARC)
	}
	if got.Passes() {
		t.Errorf("Passes() = true, want false")
	}
	if got.DKIMPass() {
		t.Errorf("DKIMPass() = true, want false")
	}
}

func TestParse_NeutralAndSoftfail(t *testing.T) {
	header := "mx.example.com; dkim=neutral; spf=softfail; dmarc=none"
	got := Parse(header)
	if got.DKIM != "neutral" || got.SPF != "softfail" || got.DMARC != "none" {
		t.Errorf("got %+v", got)
	}
	if got.Passes() {
		t.Errorf("Passes() should be false for neutral/softfail/none")
	}
}

func TestParse_MissingMethod(t *testing.T) {
	header := "mx.google.com; dkim=pass header.i=@example.com"
	got := Parse(header)
	if got.DKIM != "pass" {
		t.Errorf("DKIM = %q, want pass", got.DKIM)
	}
	if got.SPF != "" {
		t.Errorf("SPF = %q, want empty", got.SPF)
	}
	if got.DMARC != "" {
		t.Errorf("DMARC = %q, want empty", got.DMARC)
	}
}

func TestParse_MultipleHeaders_LastWins(t *testing.T) {
	// Two AR headers: an upstream one with fail, then the receiver's
	// own with pass. The receiver's (last) header should win.
	upstream := "upstream.example.com; dkim=fail; spf=fail; dmarc=fail"
	receiver := "mx.google.com; dkim=pass; spf=pass; dmarc=pass"
	got := Parse(upstream, receiver)
	if !got.Passes() {
		t.Errorf("expected receiver header to win; got %+v", got)
	}
}

func TestParse_EmptyHeader(t *testing.T) {
	got := Parse("")
	if got.DKIM != "" || got.SPF != "" || got.DMARC != "" {
		t.Errorf("empty header should yield empty result; got %+v", got)
	}
}

func TestParse_AuthServIDWithVersion(t *testing.T) {
	header := "mx.google.com 1; dkim=pass"
	got := Parse(header)
	if got.AuthServID != "mx.google.com" {
		t.Errorf("AuthServID = %q, want mx.google.com", got.AuthServID)
	}
}

func TestStripComments_Nested(t *testing.T) {
	in := "foo (outer (inner) more) bar"
	if got := stripComments(in); got != "foo  bar" {
		t.Errorf("got %q, want %q", got, "foo  bar")
	}
}

func TestUnfold_TabContinuation(t *testing.T) {
	in := "first\r\n\tsecond"
	want := "first second"
	if got := unfold(in); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
