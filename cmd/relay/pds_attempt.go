// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

type pdsAttemptHost interface {
	resolve(context.Context, string) (pdsTarget, error)
	claim(context.Context, pdsTarget, pdsClaim) (pdsState, error)
	message(context.Context, pdsTarget, pdsClaim, pdsState) ([]byte, error)
	recordResult(context.Context, pdsTarget, pdsClaim, []pdsOutcome) error
}

func runPDSAttemptWithPreparation(ctx context.Context, host pdsAttemptHost, actor string, claim pdsClaim, beforeClaim, prepare func(context.Context) error, deliver func(context.Context, pdsState, []byte) ([]pdsOutcome, error)) ([]pdsOutcome, error) {
	if host == nil || actor == "" || claim.OperationID == "" || claim.RequestDigest == "" || claim.Attempt == 0 || claim.Attempt > 5 || len(claim.Recipients) == 0 || len(claim.Recipients) > 100 || claim.ClaimToken != "" || deliver == nil {
		return nil, errors.New("invalid PDS delivery request")
	}
	seen := make(map[string]bool, len(claim.Recipients))
	for _, recipient := range claim.Recipients {
		if recipient == "" || seen[recipient] {
			return nil, errors.New("invalid PDS delivery recipients")
		}
		seen[recipient] = true
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, err
	}
	claim.ClaimToken = base64.RawURLEncoding.EncodeToString(token[:])
	clear(token[:])
	target, err := host.resolve(ctx, actor)
	if err != nil {
		return nil, err
	}
	if target.RepoDID != actor || claim.TargetDigest == "" || claim.TargetDigest != pdsTargetDigest(target) {
		return nil, errors.New("PDS submission actor mismatch")
	}
	if beforeClaim != nil {
		if err := beforeClaim(ctx); err != nil {
			return nil, err
		}
	}
	claim.readAfterPreparation = prepare != nil
	state, err := host.claim(ctx, target, claim)
	if err != nil && ctx.Err() == nil {
		state, err = host.claim(ctx, target, claim)
	}
	if err != nil {
		return nil, err
	}
	var preparationErr error
	if prepare != nil {
		preparationErr = prepare(ctx)
	}
	var raw []byte
	var readErr error
	if preparationErr == nil {
		raw, readErr = host.message(ctx, target, claim, state)
	}
	clear(state.message)
	state.message = nil
	var outcomes []pdsOutcome
	var deliveryErr error
	if preparationErr == nil && readErr == nil {
		defer clear(raw)
		outcomes, deliveryErr = deliver(ctx, state, raw)
	}
	if preparationErr != nil || readErr != nil || deliveryErr != nil || len(outcomes) != len(claim.Recipients) {
		status := "ambiguous"
		if preparationErr != nil {
			status = "failed"
		} else if readErr != nil {
			status = "retry"
		}
		outcomes = make([]pdsOutcome, len(claim.Recipients))
		for i, recipient := range claim.Recipients {
			outcomes[i] = pdsOutcome{Recipient: recipient, Status: status}
		}
	} else {
		for i, recipient := range claim.Recipients {
			if outcomes[i].Recipient != recipient {
				return nil, errors.New("PDS delivery outcome mismatch")
			}
		}
	}
	err = host.recordResult(ctx, target, claim, outcomes)
	if err != nil && ctx.Err() == nil {
		err = host.recordResult(ctx, target, claim, outcomes)
	}
	if err != nil {
		return nil, err
	}
	if preparationErr != nil {
		return outcomes, preparationErr
	}
	if readErr != nil {
		return outcomes, readErr
	}
	if deliveryErr != nil {
		return outcomes, deliveryErr
	}
	return outcomes, nil
}
