// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
)

// MaxAliasTargets bounds the delivery amplification one alias can create.
// Ten is enough for a small operating circle while keeping one inbound
// message from becoming an unbounded number of outbound handoffs.
const MaxAliasTargets = 10

// ErrInvalidAliasTargets is returned when a forwarding target list is empty,
// malformed, or exceeds MaxAliasTargets.
var ErrInvalidAliasTargets = errors.New("relaystore: invalid alias targets")

// NormalizeAliasTargets validates a comma-separated list of bare mailbox
// addresses, trims whitespace around each entry, and returns both the
// canonical stored value and the individual delivery targets. Display names,
// empty entries, and header-shaped input are rejected.
func NormalizeAliasTargets(raw string) (canonical string, targets []string, err error) {
	parts := strings.Split(raw, ",")
	if len(parts) == 0 || len(parts) > MaxAliasTargets {
		return "", nil, fmt.Errorf("%w: expected 1-%d addresses", ErrInvalidAliasTargets, MaxAliasTargets)
	}

	targets = make([]string, 0, len(parts))
	for i, part := range parts {
		target := strings.TrimSpace(part)
		if target == "" {
			return "", nil, fmt.Errorf("%w: empty address at position %d", ErrInvalidAliasTargets, i+1)
		}
		parsed, parseErr := mail.ParseAddress(target)
		if parseErr != nil || parsed.Name != "" || parsed.Address != target {
			return "", nil, fmt.Errorf("%w: address at position %d must be a bare mailbox", ErrInvalidAliasTargets, i+1)
		}
		targets = append(targets, target)
	}

	return strings.Join(targets, ","), targets, nil
}
