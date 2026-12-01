// SPDX-License-Identifier: AGPL-3.0-or-later

// Package notify delivers signed operator webhook notifications for
// comail events (key rotations, security alerts, etc.) and ships a
// reference verifier for receivers.
//
// Signatures follow the Stripe-style replay-protected format:
//
//	X-Atmos-Signature: t=<unix_ts>,v1=<hex_hmac_sha256>
//
// where the HMAC input is "<unix_ts>.<request_body>". Receivers MUST reject
// timestamps outside a bounded window to prevent replay.
package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// defaultMaxAge is the default replay window when callers pass 0.
const defaultMaxAge = 5 * time.Minute

// Sentinel errors returned by VerifySignature. Callers SHOULD use errors.Is
// so that wrapping remains safe.
var (
	// ErrSignatureMismatch indicates the v1 HMAC did not match the expected
	// value for the provided body/secret/timestamp. Constant-time compared.
	ErrSignatureMismatch = errors.New("notify: signature mismatch")

	// ErrTimestampTooOld indicates the signed timestamp is outside the
	// permitted window (in the past beyond maxAge, or too far in the future).
	ErrTimestampTooOld = errors.New("notify: timestamp outside permitted window")

	// ErrMalformedSignature indicates the header could not be parsed into
	// the expected "t=<unix>,v1=<hex>" form.
	ErrMalformedSignature = errors.New("notify: malformed signature header")
)

// VerifySignature checks that `header` (value of X-Atmos-Signature)
// authenticates `body` with `secret`, and that the embedded timestamp is
// within `maxAge` of now. maxAge of 0 defaults to 5 minutes.
//
// Returns nil on success; one of ErrSignatureMismatch, ErrTimestampTooOld,
// or ErrMalformedSignature otherwise. Unknown header keys are ignored for
// forward compatibility with future signature versions.
func VerifySignature(body []byte, header, secret string, maxAge time.Duration) error {
	if maxAge <= 0 {
		maxAge = defaultMaxAge
	}

	ts, v1, err := parseSignatureHeader(header)
	if err != nil {
		return err
	}

	// Decode hex early so we can use constant-time compare on raw bytes.
	gotSig, err := hex.DecodeString(v1)
	if err != nil {
		return ErrMalformedSignature
	}

	// Window check: |now - ts| must be <= maxAge. Both future-skew and
	// past-staleness are rejected, with ErrTimestampTooOld covering both.
	now := time.Now().Unix()
	delta := now - ts
	if delta < 0 {
		delta = -delta
	}
	if time.Duration(delta)*time.Second > maxAge {
		return ErrTimestampTooOld
	}

	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := fmt.Fprintf(mac, "%d.%s", ts, body); err != nil {
		// hash.Hash.Write never errors per the hash.Hash contract, but we
		// handle it explicitly to keep security code free of silent _ = ...
		return fmt.Errorf("notify: hmac write failed: %w", err)
	}
	expected := mac.Sum(nil)

	if !hmac.Equal(expected, gotSig) {
		return ErrSignatureMismatch
	}
	return nil
}

// parseSignatureHeader extracts the t= and v1= fields from a header value
// like "t=1700000000,v1=abcd...,future=x". Unknown keys are ignored.
// Returns ErrMalformedSignature if t or v1 are missing, or if t is not an
// integer.
func parseSignatureHeader(header string) (ts int64, v1 string, err error) {
	if header == "" {
		return 0, "", ErrMalformedSignature
	}

	var haveTS, haveV1 bool
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 || eq == len(part)-1 {
			// Missing key or value.
			return 0, "", ErrMalformedSignature
		}
		k, v := part[:eq], part[eq+1:]
		switch k {
		case "t":
			n, parseErr := strconv.ParseInt(v, 10, 64)
			if parseErr != nil {
				return 0, "", ErrMalformedSignature
			}
			ts = n
			haveTS = true
		case "v1":
			v1 = v
			haveV1 = true
		default:
			// Unknown — ignore for forward compat (e.g. future v2=).
		}
	}

	if !haveTS || !haveV1 {
		return 0, "", ErrMalformedSignature
	}
	return ts, v1, nil
}
