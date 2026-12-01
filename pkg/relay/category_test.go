// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"strings"
	"testing"
)

func TestMessageCategory_IsUserInitiatedTransactional(t *testing.T) {
	cases := []struct {
		c    MessageCategory
		want bool
	}{
		{CategoryLoginLink, true},
		{CategoryPasswordReset, true},
		{CategoryOTP, true},
		{CategoryVerification, true},
		{CategoryBulk, false},
		{CategoryBroadcast, false},
		{CategoryDefault, false},
		{MessageCategory("garbage"), false},
	}
	for _, tc := range cases {
		if got := tc.c.IsUserInitiatedTransactional(); got != tc.want {
			t.Errorf("%q.IsUserInitiatedTransactional() = %v, want %v", tc.c, got, tc.want)
		}
	}
}

func TestMessageCategory_RequiresUnsubscribe(t *testing.T) {
	cases := []struct {
		c    MessageCategory
		want bool
	}{
		{CategoryBulk, true},
		{CategoryBroadcast, true},
		{CategoryLoginLink, false},
		{CategoryPasswordReset, false},
		{CategoryOTP, false},
		{CategoryVerification, false},
		{CategoryDefault, false},
		{MessageCategory("garbage"), false},
	}
	for _, tc := range cases {
		if got := tc.c.RequiresUnsubscribe(); got != tc.want {
			t.Errorf("%q.RequiresUnsubscribe() = %v, want %v", tc.c, got, tc.want)
		}
	}
}

// Only a recognized transactional category can request the unsubscribe exception.
func TestCategoryUnsubscribeExceptionRequiresExplicitTransactionalClaim(t *testing.T) {
	const tail = "From: a@b.com\r\nSubject: x\r\n\r\nbody"

	bypasses := func(raw string) bool {
		return ParseCategory([]byte(raw)).IsUserInitiatedTransactional()
	}

	if bypasses(tail) {
		t.Error("untagged mail claimed an unsubscribe exception")
	}
	if bypasses("X-Atmos-Category: transactional\r\n" + tail) {
		t.Error("unrecognized category claimed an unsubscribe exception")
	}
	if bypasses("X-Atmos-Category: not-a-real-category\r\n" + tail) {
		t.Error("invented category name claimed an unsubscribe exception")
	}
	if bypasses("X-Atmos-Category: bulk\r\n" + tail) {
		t.Error("bulk mail claimed an unsubscribe exception")
	}
	if !bypasses("X-Atmos-Category: mfa-otp\r\n" + tail) {
		t.Error("mfa-otp should qualify for the unsubscribe-only exception")
	}
}

func TestMessageCategory_FeedbackIDValue(t *testing.T) {
	cases := []struct {
		c    MessageCategory
		want string
	}{
		{CategoryLoginLink, "transactional"},
		{CategoryPasswordReset, "transactional"},
		{CategoryOTP, "transactional"},
		{CategoryVerification, "transactional"},
		{MessageCategory(""), "transactional"},
		{CategoryBulk, "bulk"},
		{CategoryBroadcast, "broadcast"},
	}
	for _, tc := range cases {
		if got := tc.c.FeedbackIDValue(); got != tc.want {
			t.Errorf("%q.FeedbackIDValue() = %q, want %q", tc.c, got, tc.want)
		}
	}
}

func TestParseCategory(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want MessageCategory
	}{
		{
			name: "missing header defaults to untagged",
			raw:  "From: a@x.test\r\nTo: b@y.test\r\nSubject: hi\r\n\r\nbody",
			want: CategoryDefault,
		},
		{
			name: "login-link recognized",
			raw:  "X-Atmos-Category: login-link\r\nFrom: a@x.test\r\n\r\nbody",
			want: CategoryLoginLink,
		},
		{
			name: "case-insensitive header name and value",
			raw:  "x-atmos-category: LOGIN-LINK\r\nFrom: a@x.test\r\n\r\nbody",
			want: CategoryLoginLink,
		},
		{
			name: "password-reset recognized",
			raw:  "X-Atmos-Category: password-reset\r\n\r\nbody",
			want: CategoryPasswordReset,
		},
		{
			name: "mfa-otp recognized",
			raw:  "X-Atmos-Category: mfa-otp\r\n\r\nbody",
			want: CategoryOTP,
		},
		{
			name: "verification recognized",
			raw:  "X-Atmos-Category: verification\r\n\r\nbody",
			want: CategoryVerification,
		},
		{
			name: "bulk recognized",
			raw:  "X-Atmos-Category: bulk\r\n\r\nbody",
			want: CategoryBulk,
		},
		{
			name: "broadcast recognized",
			raw:  "X-Atmos-Category: broadcast\r\n\r\nbody",
			want: CategoryBroadcast,
		},
		{
			name: "unknown value falls back to default",
			raw:  "X-Atmos-Category: marketing-blast\r\n\r\nbody",
			want: CategoryDefault,
		},
		{
			name: "empty value falls back to default",
			raw:  "X-Atmos-Category:\r\n\r\nbody",
			want: CategoryDefault,
		},
		{
			name: "whitespace around value tolerated",
			raw:  "X-Atmos-Category:    login-link   \r\n\r\nbody",
			want: CategoryLoginLink,
		},
		{
			name: "LF-only line endings",
			raw:  "X-Atmos-Category: mfa-otp\nFrom: a@x.test\n\nbody",
			want: CategoryOTP,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseCategory([]byte(tc.raw)); got != tc.want {
				t.Errorf("ParseCategory() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStripCategoryHeader_Basic(t *testing.T) {
	in := "From: a@x.test\r\nX-Atmos-Category: login-link\r\nSubject: hi\r\n\r\nbody bytes"
	out := string(StripCategoryHeader([]byte(in)))
	if strings.Contains(strings.ToLower(out), "x-atmos-category") {
		t.Fatalf("header survived strip: %q", out)
	}
	if !strings.HasSuffix(out, "\r\n\r\nbody bytes") {
		t.Fatalf("body corrupted: %q", out)
	}
	if !strings.Contains(out, "From: a@x.test") || !strings.Contains(out, "Subject: hi") {
		t.Fatalf("other headers lost: %q", out)
	}
}

func TestStripCategoryHeader_FoldedContinuation(t *testing.T) {
	// RFC 5322 folded continuation: a header line followed by lines
	// starting with whitespace belongs to the same header. The strip
	// must drop those continuations along with the leading line.
	in := "From: a@x.test\r\n" +
		"X-Atmos-Category: login-\r\n" +
		"\tlink\r\n" +
		"Subject: hi\r\n" +
		"\r\nbody"
	out := string(StripCategoryHeader([]byte(in)))
	if strings.Contains(strings.ToLower(out), "x-atmos-category") {
		t.Fatalf("header survived strip: %q", out)
	}
	// Continuation line "\tlink" must not leak as a stray header.
	if strings.Contains(out, "\tlink") {
		t.Fatalf("continuation line leaked: %q", out)
	}
	if !strings.Contains(out, "From: a@x.test") || !strings.Contains(out, "Subject: hi") {
		t.Fatalf("other headers lost: %q", out)
	}
	if !strings.HasSuffix(out, "\r\n\r\nbody") {
		t.Fatalf("body corrupted: %q", out)
	}
}

func TestStripCategoryHeader_MultipleOccurrences(t *testing.T) {
	in := "X-Atmos-Category: login-link\r\nFrom: a@x.test\r\nX-Atmos-Category: bulk\r\n\r\nb"
	out := string(StripCategoryHeader([]byte(in)))
	if strings.Contains(strings.ToLower(out), "x-atmos-category") {
		t.Fatalf("header survived strip: %q", out)
	}
	if !strings.Contains(out, "From: a@x.test") {
		t.Fatalf("other header lost: %q", out)
	}
}

func TestStripCategoryHeader_LFOnly(t *testing.T) {
	in := "From: a@x.test\nX-Atmos-Category: mfa-otp\nSubject: hi\n\nbody"
	out := string(StripCategoryHeader([]byte(in)))
	if strings.Contains(strings.ToLower(out), "x-atmos-category") {
		t.Fatalf("header survived strip: %q", out)
	}
	if !bytes.HasSuffix([]byte(out), []byte("\n\nbody")) {
		t.Fatalf("body corrupted: %q", out)
	}
}

func TestStripCategoryHeader_NotPresent(t *testing.T) {
	in := "From: a@x.test\r\nSubject: hi\r\n\r\nbody"
	out := string(StripCategoryHeader([]byte(in)))
	if out != in {
		t.Fatalf("strip altered message that didn't have the header:\nin:  %q\nout: %q", in, out)
	}
}

func TestStripCategoryHeader_PreservesBodyWithDoubleSeparator(t *testing.T) {
	// Body contains a CRLFCRLF-looking sequence. The strip must split
	// on the FIRST header/body boundary and leave the body verbatim.
	body := "para1\r\n\r\npara2\r\n\r\npara3"
	in := "X-Atmos-Category: bulk\r\nFrom: a@x.test\r\n\r\n" + body
	out := string(StripCategoryHeader([]byte(in)))
	if !strings.HasSuffix(out, "\r\n\r\n"+body) {
		t.Fatalf("body corrupted:\nin:  %q\nout: %q", in, out)
	}
}
