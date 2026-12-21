// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

type creditBillingConfig struct {
	AccountsURL               string `json:"accountsUrl"`
	TokenFile                 string `json:"tokenFile"`
	Enforce                   bool   `json:"enforce,omitempty"`
	PollSeconds               int64  `json:"pollSeconds,omitempty"`
	MaxOutageGraceSeconds     *int64 `json:"maxOutageGraceSeconds,omitempty"`
	MaxOutageOverdraftCredits *int64 `json:"maxOutageOverdraftCredits,omitempty"`
}

func (cfg *creditBillingConfig) configure(store *relaystore.Store) (*relay.CreditBillingWorker, *relaystore.CreditPolicy, error) {
	if cfg == nil {
		return nil, nil, nil
	}
	pollSeconds := cfg.PollSeconds
	if pollSeconds == 0 {
		pollSeconds = 30
	}
	graceSeconds, overdraft := int64(15*60), int64(25)
	if cfg.MaxOutageGraceSeconds != nil {
		graceSeconds = *cfg.MaxOutageGraceSeconds
	}
	if cfg.MaxOutageOverdraftCredits != nil {
		overdraft = *cfg.MaxOutageOverdraftCredits
	}
	const maxSeconds = math.MaxInt64 / int64(time.Second)
	if pollSeconds < 0 || pollSeconds > maxSeconds || graceSeconds < 0 || graceSeconds > maxSeconds || overdraft < 0 {
		return nil, nil, errors.New("invalid credit billing poll or outage limits")
	}
	token, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read credit billing token: %w", err)
	}
	defer clear(token)
	worker, err := relay.NewCreditBillingWorker(store, cfg.AccountsURL, strings.TrimSpace(string(token)), time.Duration(pollSeconds)*time.Second)
	if err != nil {
		return nil, nil, err
	}
	return worker, &relaystore.CreditPolicy{
		Enforce: cfg.Enforce, MaxOutageGrace: time.Duration(graceSeconds) * time.Second,
		MaxOutageOverdraft: overdraft,
	}, nil
}
