// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
)

func TestHasUnsubscribeHeaders_NeitherPresent(t *testing.T) {
	msg := []byte("From: a@x.test\r\nTo: b@y.test\r\nSubject: hi\r\n\r\nbody")
	if HasUnsubscribeHeaders(msg) {
		t.Error("expected false when neither header is present")
	}
}

func TestHasUnsubscribeHeaders_ListUnsubscribePresent(t *testing.T) {
	msg := []byte("From: a@x.test\r\nList-Unsubscribe: <https://x/u>\r\n\r\nbody")
	if !HasUnsubscribeHeaders(msg) {
		t.Error("expected true when List-Unsubscribe is present")
	}
}

func TestHasUnsubscribeHeaders_ListUnsubscribePostPresent(t *testing.T) {
	msg := []byte("From: a@x.test\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\nbody")
	if !HasUnsubscribeHeaders(msg) {
		t.Error("expected true when List-Unsubscribe-Post is present")
	}
}

func TestHasUnsubscribeHeaders_BothPresent(t *testing.T) {
	msg := []byte("List-Unsubscribe: <https://x/u>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\nbody")
	if !HasUnsubscribeHeaders(msg) {
		t.Error("expected true when both headers are present")
	}
}

func TestHasUnsubscribeHeaders_CaseInsensitive(t *testing.T) {
	cases := []string{
		"LIST-UNSUBSCRIBE: <https://x/u>\r\n\r\nbody",
		"list-unsubscribe: <https://x/u>\r\n\r\nbody",
		"List-Unsubscribe: <https://x/u>\r\n\r\nbody",
		"LiSt-UnSuBsCrIbE: <https://x/u>\r\n\r\nbody",
		"LIST-UNSUBSCRIBE-POST: List-Unsubscribe=One-Click\r\n\r\nbody",
		"list-unsubscribe-post: List-Unsubscribe=One-Click\r\n\r\nbody",
	}
	for i, msg := range cases {
		if !HasUnsubscribeHeaders([]byte(msg)) {
			t.Errorf("case %d: expected true for case-insensitive match: %q", i, msg)
		}
	}
}

func TestHasUnsubscribeHeaders_LFOnly(t *testing.T) {
	msg := []byte("From: a@x.test\nList-Unsubscribe: <https://x/u>\n\nbody")
	if !HasUnsubscribeHeaders(msg) {
		t.Error("expected true with LF-only line endings")
	}
}

func TestHasUnsubscribeHeaders_FoldedContinuation(t *testing.T) {
	// Folded continuation lines start with WSP and belong to the
	// preceding header. A continuation line that happens to contain
	// "List-Unsubscribe:" must NOT be counted as a new header.
	msg := []byte("From: a@x.test\r\n" +
		"X-Custom: some\r\n" +
		"\tList-Unsubscribe: not-a-real-header\r\n" +
		"\r\nbody")
	if HasUnsubscribeHeaders(msg) {
		t.Error("folded continuation line must not be recognized as a new header")
	}
}

func TestHasUnsubscribeHeaders_BodyNotScanned(t *testing.T) {
	// "List-Unsubscribe:" appearing in the body must NOT trigger a match.
	msg := []byte("From: a@x.test\r\nSubject: hi\r\n\r\nList-Unsubscribe: <https://x/u>\r\n")
	if HasUnsubscribeHeaders(msg) {
		t.Error("body content must not be scanned for headers")
	}
}

func TestHasUnsubscribeHeaders_NoBodySeparator(t *testing.T) {
	// Headers only, no blank line terminator.
	msg := []byte("From: a@x.test\r\nList-Unsubscribe: <https://x/u>")
	if !HasUnsubscribeHeaders(msg) {
		t.Error("expected true when header present and no body separator")
	}
}

func TestHasUnsubscribeHeaders_EmptyInput(t *testing.T) {
	if HasUnsubscribeHeaders([]byte("")) {
		t.Error("expected false for empty input")
	}
}

func TestHasUnsubscribeHeaders_OnlyBodySeparator(t *testing.T) {
	if HasUnsubscribeHeaders([]byte("\r\n\r\nbody")) {
		t.Error("expected false when only body separator + body")
	}
}

func TestHasUnsubscribeHeaders_HeaderInBodyWithLFLF(t *testing.T) {
	msg := []byte("From: a@x.test\nSubject: hi\n\nList-Unsubscribe: <https://x/u>\n")
	if HasUnsubscribeHeaders(msg) {
		t.Error("body content after LFLF must not be scanned")
	}
}

func TestHasUnsubscribeHeaders_MixedCRLFAndLF(t *testing.T) {
	// First header uses CRLF, second uses LF, boundary is LFLF.
	msg := []byte("From: a@x.test\r\nList-Unsubscribe: <https://x/u>\n\nbody")
	if !HasUnsubscribeHeaders(msg) {
		t.Error("expected true with mixed CRLF/LF header lines")
	}
}

func TestHasUnsubscribeHeaders_MixedBoundaryCRLFPlusLF(t *testing.T) {
	// Headers use CRLF, but the blank-line boundary is CRLF+LF
	// (a CR from the CRLF, then a bare LF). The one-pass scanner
	// trims the trailing CR and sees an empty logical line.
	msg := []byte("From: a@x.test\r\nList-Unsubscribe: <https://x/u>\r\n\nbody")
	if !HasUnsubscribeHeaders(msg) {
		t.Error("expected true with mixed CRLF+LF boundary")
	}
}

func TestHasUnsubscribeHeaders_CRLFCRLFBeforeLFLFInBody(t *testing.T) {
	// CRLFCRLF boundary comes first; a later LFLF in the body must
	// not override the earlier boundary. The scanner stops at the
	// first empty logical line.
	msg := []byte("From: a@x.test\r\nList-Unsubscribe: <https://x/u>\r\n\r\nbody\n\nmore body")
	if !HasUnsubscribeHeaders(msg) {
		t.Error("expected true — CRLFCRLF boundary must be recognized")
	}
}

func TestHasUnsubscribeHeaders_LFLFBeforeCRLFCRLFInBody(t *testing.T) {
	// LFLF boundary comes first; a later CRLFCRLF in the body must
	// not override the earlier boundary.
	msg := []byte("From: a@x.test\nList-Unsubscribe: <https://x/u>\n\nbody\r\n\r\nmore body")
	if !HasUnsubscribeHeaders(msg) {
		t.Error("expected true — LFLF boundary must be recognized")
	}
}

func TestHasUnsubscribeHeaders_BodyListUnsubscribeAfterCRLFCRLF(t *testing.T) {
	// "List-Unsubscribe:" in the body after a CRLFCRLF boundary must
	// not trigger a match, even when a later LFLF also appears.
	msg := []byte("From: a@x.test\r\nSubject: hi\r\n\r\nList-Unsubscribe: <https://x/u>\n\nmore")
	if HasUnsubscribeHeaders(msg) {
		t.Error("body content after CRLFCRLF must not be scanned")
	}
}
