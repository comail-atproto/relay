// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// ErrControlUnavailable means current domain control could not be determined
// because one or more authoritative lookups failed. Callers must treat this as
// a temporary, fail-closed result rather than conflating it with missing or
// mismatched proof.
var ErrControlUnavailable = errors.New("domain control unavailable")

// ErrProofAbsent reports a missing or invalid handle binding after successful
// lookups. It is a definitive lack of proof, not an operational outage.
var ErrProofAbsent = errors.New("domain control proof absent")

// TXTResolver queries DNS TXT records.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// HandleResolver reads a claimed handle and verifies its reverse binding.
// A DID document's claim alone is not proof of control.
type HandleResolver interface {
	ResolveHandle(ctx context.Context, did string) (string, error)
	VerifyHandle(ctx context.Context, handle, did string) error
}

// Verifier checks whether a DID controls a given domain.
type Verifier struct {
	handles    HandleResolver
	txt        TXTResolver
	forSending bool
}

// NewVerifier creates a domain control verifier.
func NewVerifier(handles HandleResolver, txt TXTResolver) *Verifier {
	return &Verifier{handles: handles, txt: txt}
}

// NewSenderVerifier can use whichever live proof succeeds first. The console
// needs a stable choice because it tells members which DNS record to keep.
func NewSenderVerifier(handles HandleResolver, txt TXTResolver) *Verifier {
	return &Verifier{handles: handles, txt: txt, forSending: true}
}

// ControlRecordName returns the full _atmos-control DNS name. Marque writes
// the zone-relative label instead; keep both forms consistent.
func ControlRecordName(domain string) string {
	return "_atmos-control." + domain
}

// Verify tries a matching handle, _atmos-control TXT, then _atproto TXT.
// The shared domain checks its dedicated control record first. When sending,
// a slow response can overlap the handle and _atproto checks.
// It returns the first successful method: handle, atmos-control or dns-txt.
// If none passes, unresolved lookup errors return ErrControlUnavailable;
// definitive absence or mismatched proofs return false without an error.
func (v *Verifier) Verify(ctx context.Context, did, domain string) (bool, string, error) {
	if !v.forSending || !strings.EqualFold(domain, "comail.at") {
		return v.verifyBindings(ctx, did, domain)
	}

	// Give the common TXT proof a head start. If it is slow, keep the
	// original request alive while checking independent proofs.
	var cancel context.CancelFunc
	delay := 2 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		delay = min(delay, time.Until(deadline)/2)
		// Leave the caller time to report a temporary verification failure.
		ctx, cancel = context.WithDeadline(ctx, deadline.Add(-min(delay, time.Millisecond)))
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	defer cancel()
	type result struct {
		ok     bool
		method string
		err    error
	}
	results := make(chan result, 2)
	go func() {
		ok, err := v.txtClaimsDID(ctx, ControlRecordName(domain), did)
		if definitivelyAbsent(err) {
			err = nil
		}
		results <- result{ok, "atmos-control", err}
	}()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	startFallback := timer.C
	var unavailable []error
	for len(unavailable) < 2 {
		select {
		case proof := <-results:
			if proof.ok {
				return true, proof.method, nil
			}
			unavailable = append(unavailable, proof.err)
		case <-startFallback:
		case <-ctx.Done():
			return false, "", fmt.Errorf("%w: %w", ErrControlUnavailable, ctx.Err())
		}
		if startFallback != nil {
			startFallback = nil
			go func() {
				ok, method, err := v.verifyBindings(ctx, did, domain)
				results <- result{ok, method, err}
			}()
		}
	}
	if err := errors.Join(unavailable...); err != nil {
		return false, "", fmt.Errorf("%w: %w", ErrControlUnavailable, err)
	}
	return false, "", nil
}

func (v *Verifier) verifyBindings(ctx context.Context, did, domain string) (bool, string, error) {
	var unavailable []error
	checkControl := func() bool {
		claimed, err := v.txtClaimsDID(ctx, ControlRecordName(domain), did)
		if err != nil && !definitivelyAbsent(err) {
			unavailable = append(unavailable, fmt.Errorf("lookup %s: %w", ControlRecordName(domain), err))
		}
		return err == nil && claimed
	}
	shared := strings.EqualFold(domain, "comail.at")
	if shared && !v.forSending && checkControl() {
		return true, "atmos-control", nil
	}

	handle, err := v.handles.ResolveHandle(ctx, did)
	if err == nil && handle != "" && handleMatchesDomain(handle, domain) {
		err = v.handles.VerifyHandle(ctx, handle, did)
		if err == nil {
			return true, "handle", nil
		}
	}
	if err != nil && !definitivelyAbsent(err) {
		unavailable = append(unavailable, fmt.Errorf("resolve handle: %w", err))
	}

	// This proof is independent of atproto handle ownership.
	if !shared && checkControl() {
		return true, "atmos-control", nil
	}

	atprotoName := "_atproto." + domain
	claimed, err := v.txtClaimsDID(ctx, atprotoName, did)
	if err == nil && claimed {
		return true, "dns-txt", nil
	}
	if err != nil && !definitivelyAbsent(err) {
		unavailable = append(unavailable, fmt.Errorf("lookup %s: %w", atprotoName, err))
	}

	if len(unavailable) > 0 {
		return false, "", fmt.Errorf("%w: %w", ErrControlUnavailable, errors.Join(unavailable...))
	}

	return false, "", nil
}

// AtprotoConflict reports another DID named by _atproto.<domain>. It is
// diagnostic only: lookup errors return no conflict, and Verify can still
// accept the member's independent _atmos-control proof.
func (v *Verifier) AtprotoConflict(ctx context.Context, did, domain string) (conflictDID string, conflict bool) {
	records, err := v.txt.LookupTXT(ctx, "_atproto."+domain)
	if err != nil {
		return "", false
	}
	for _, txt := range records {
		s := strings.TrimSpace(txt)
		other, ok := strings.CutPrefix(s, "did=")
		if !ok || other == "" {
			continue
		}
		if other != did {
			return other, true
		}
	}
	return "", false
}

// txtClaimsDID requires an exact did=<did> match after whitespace trimming
// and preserves lookup errors for Verify. Conflicting _atproto claims are
// invalid; _atmos-control may grant authority to more than one DID.
func (v *Verifier) txtClaimsDID(ctx context.Context, name, did string) (bool, error) {
	records, err := v.txt.LookupTXT(ctx, name)
	if err != nil {
		return false, err
	}
	claimed := false
	for _, txt := range records {
		value := strings.TrimSpace(txt)
		if strings.HasPrefix(name, "_atproto.") && strings.HasPrefix(value, "did=") && value != "did="+did {
			return false, nil
		}
		if value == "did="+did {
			claimed = true
		}
	}
	return claimed, nil
}

func definitivelyAbsent(err error) bool {
	if errors.Is(err, ErrProofAbsent) {
		return true
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// handleMatchesDomain ignores case and one trailing dot. A subdomain handle
// does not prove control of its parent; that requires a matching TXT proof.
func handleMatchesDomain(handle, domain string) bool {
	handle = strings.ToLower(strings.TrimSuffix(handle, "."))
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	return handle == domain
}
