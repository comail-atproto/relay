// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"
)

func sign(t *testing.T, secret string, ts int64, body []byte) string {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := fmt.Fprintf(mac, "%d.%s", ts, body); err != nil {
		t.Fatalf("mac.Write: %v", err)
	}
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

func TestVerifySignature(t *testing.T) {
	const secret = "correct horse battery staple"
	body := []byte(`{"event":"rotation","did":"did:plc:abc"}`)
	now := time.Now().Unix()

	goodHeader := sign(t, secret, now, body)

	tests := []struct {
		name   string
		body   []byte
		header string
		secret string
		maxAge time.Duration
		want   error
	}{
		{
			name:   "valid",
			body:   body,
			header: goodHeader,
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   nil,
		},
		{
			name:   "wrong secret",
			body:   body,
			header: goodHeader,
			secret: "different",
			maxAge: 5 * time.Minute,
			want:   ErrSignatureMismatch,
		},
		{
			name:   "tampered body",
			body:   []byte(`{"event":"evil"}`),
			header: goodHeader,
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   ErrSignatureMismatch,
		},
		{
			name:   "stale timestamp (6 min old with 5 min window)",
			body:   body,
			header: sign(t, secret, time.Now().Add(-6*time.Minute).Unix(), body),
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   ErrTimestampTooOld,
		},
		{
			name:   "stale timestamp with default (0 maxAge → 5 min)",
			body:   body,
			header: sign(t, secret, time.Now().Add(-10*time.Minute).Unix(), body),
			secret: secret,
			maxAge: 0,
			want:   ErrTimestampTooOld,
		},
		{
			name:   "future timestamp beyond window",
			body:   body,
			header: sign(t, secret, time.Now().Add(10*time.Minute).Unix(), body),
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   ErrTimestampTooOld,
		},
		{
			name:   "missing t=",
			body:   body,
			header: "v1=deadbeef",
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   ErrMalformedSignature,
		},
		{
			name:   "missing v1=",
			body:   body,
			header: fmt.Sprintf("t=%d", now),
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   ErrMalformedSignature,
		},
		{
			name:   "v1 not hex",
			body:   body,
			header: fmt.Sprintf("t=%d,v1=NOTHEX!!", now),
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   ErrMalformedSignature,
		},
		{
			name:   "t not integer",
			body:   body,
			header: "t=not-a-number,v1=abcd",
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   ErrMalformedSignature,
		},
		{
			name:   "empty header",
			body:   body,
			header: "",
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   ErrMalformedSignature,
		},
		{
			name:   "malformed kv pair",
			body:   body,
			header: "t,v1=abc",
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   ErrMalformedSignature,
		},
		{
			name:   "unknown kv ignored (forward compat)",
			body:   body,
			header: goodHeader + ",v2=future",
			secret: secret,
			maxAge: 5 * time.Minute,
			want:   nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifySignature(tc.body, tc.header, tc.secret, tc.maxAge)
			if !errors.Is(err, tc.want) {
				t.Errorf("VerifySignature() err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestVerifySignature_ConstantTime verifies we compare with hmac.Equal, not ==.
// We can't truly detect constant-time comparison in a unit test, so this is a
// smoke test: mismatched signatures of equal length still produce the
// mismatch error (not a panic, not a malformed error).
func TestVerifySignature_ConstantTime(t *testing.T) {
	const secret = "s"
	body := []byte(`{}`)
	ts := time.Now().Unix()
	wrong := hex.EncodeToString(make([]byte, sha256.Size)) // all-zero sig, same length as real sig
	header := fmt.Sprintf("t=%d,v1=%s", ts, wrong)
	err := VerifySignature(body, header, secret, 5*time.Minute)
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("err=%v, want ErrSignatureMismatch", err)
	}
}
