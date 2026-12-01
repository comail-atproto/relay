// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestNormalizeAliasTargets(t *testing.T) {
	canonical, targets, err := NormalizeAliasTargets(" alice@example.com,  bob@example.net ")
	if err != nil {
		t.Fatalf("NormalizeAliasTargets: %v", err)
	}
	if canonical != "alice@example.com,bob@example.net" {
		t.Errorf("canonical = %q", canonical)
	}
	if len(targets) != 2 || targets[0] != "alice@example.com" || targets[1] != "bob@example.net" {
		t.Errorf("targets = %#v", targets)
	}
}

func TestNormalizeAliasTargetsRejectsInvalidLists(t *testing.T) {
	tooMany := strings.Repeat("person@example.com,", MaxAliasTargets) + "last@example.com"
	for _, raw := range []string{
		"",
		"alice@example.com,",
		"alice@example.com,,bob@example.net",
		"Alice <alice@example.com>,bob@example.net",
		"not-an-email,bob@example.net",
		tooMany,
	} {
		t.Run(raw, func(t *testing.T) {
			if _, _, err := NormalizeAliasTargets(raw); !errors.Is(err, ErrInvalidAliasTargets) {
				t.Fatalf("NormalizeAliasTargets(%q) error = %v, want ErrInvalidAliasTargets", raw, err)
			}
		})
	}
}

func TestCreateAndUpdateAliasNormalizeTargetLists(t *testing.T) {
	s := testAliasStore(t)
	ctx := context.Background()

	created, err := s.CreateAlias(ctx, "did:plc:circle", "ops", "example.com", " alice@example.com, bob@example.net ")
	if err != nil {
		t.Fatalf("CreateAlias: %v", err)
	}
	if created.TargetEmail != "alice@example.com,bob@example.net" {
		t.Errorf("created target = %q", created.TargetEmail)
	}

	updated, err := s.UpdateAliasTarget(ctx, created.DID, created.ID, "carol@example.org, dave@example.test")
	if err != nil {
		t.Fatalf("UpdateAliasTarget: %v", err)
	}
	if updated.TargetEmail != "carol@example.org,dave@example.test" {
		t.Errorf("updated target = %q", updated.TargetEmail)
	}

	if _, err := s.UpdateAliasTarget(ctx, created.DID, created.ID, "carol@example.org,"); !errors.Is(err, ErrInvalidAliasTargets) {
		t.Fatalf("invalid update error = %v, want ErrInvalidAliasTargets", err)
	}
}
