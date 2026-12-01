// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

import (
	"context"
	"testing"

	"github.com/open-feature/go-sdk/openfeature"
)

// ctxWith builds a FlattenedContext carrying a targeting key, the way the
// SDK flattens an EvaluationContext before calling the provider.
func ctxWith(did string) openfeature.FlattenedContext {
	if did == "" {
		return openfeature.FlattenedContext{}
	}
	return openfeature.FlattenedContext{openfeature.TargetingKey: did}
}

func TestParseTargeting_RolloutAndDIDs(t *testing.T) {
	tgt := ParseTargetingFromSlice([]string{
		"ATMOS_FEATURE_BETA_ROLLOUT=25",
		"ATMOS_FEATURE_BETA_DIDS=did:plc:a, did:plc:b ,, did:plc:c",
		"UNRELATED=x",
	})
	got := tgt["beta"]
	if got.Rollout != 25 {
		t.Errorf("rollout = %d, want 25", got.Rollout)
	}
	if len(got.Allowlist) != 3 {
		t.Fatalf("allowlist = %v, want 3 entries (blanks dropped)", got.Allowlist)
	}
	if got.Allowlist[0] != "did:plc:a" || got.Allowlist[2] != "did:plc:c" {
		t.Errorf("allowlist not trimmed/ordered: %v", got.Allowlist)
	}
}

func TestParseTargeting_ClampsAndIgnoresMalformed(t *testing.T) {
	tgt := ParseTargetingFromSlice([]string{
		"ATMOS_FEATURE_A_ROLLOUT=150", // clamp to 100
		"ATMOS_FEATURE_B_ROLLOUT=-5",  // clamp to 0
		"ATMOS_FEATURE_C_ROLLOUT=abc", // unparseable -> 0
	})
	if tgt["a"].Rollout != 100 {
		t.Errorf("a rollout = %d, want clamped 100", tgt["a"].Rollout)
	}
	if tgt["b"].Rollout != 0 {
		t.Errorf("b rollout = %d, want clamped 0", tgt["b"].Rollout)
	}
	if tgt["c"].Rollout != 0 {
		t.Errorf("c rollout = %d, want 0 for malformed", tgt["c"].Rollout)
	}
}

// The reserved targeting suffixes must NOT leak into the boolean Features
// map as phantom flags.
func TestParseFromSlice_SkipsReservedTargetingSuffixes(t *testing.T) {
	f := ParseFromSlice([]string{
		"ATMOS_FEATURE_TEST_DYNAMIC=true",
		"ATMOS_FEATURE_TEST_DYNAMIC_ROLLOUT=10",
		"ATMOS_FEATURE_TEST_DYNAMIC_DIDS=did:plc:x",
	})
	if !f.IsEnabled("test_dynamic") {
		t.Error("test_dynamic should be true")
	}
	if _, present := f.Lookup("test_dynamic_rollout"); present {
		t.Error("test_dynamic_rollout leaked into Features as a phantom flag")
	}
	if _, present := f.Lookup("test_dynamic_dids"); present {
		t.Error("test_dynamic_dids leaked into Features as a phantom flag")
	}
}

func TestEnvProvider_ExplicitBoolBeatsTargeting(t *testing.T) {
	// Explicit false is the kill switch: off for everyone, allowlist included.
	tgt := map[string]Targeting{"beta": {Rollout: 100, Allowlist: []string{"did:plc:pinned"}}}
	p := NewEnvProviderWithTargeting(Features{"beta": false}, tgt)

	for _, did := range []string{"did:plc:pinned", "did:plc:rand", ""} {
		got := p.BooleanEvaluation(context.Background(), "beta", false, ctxWith(did))
		if got.Value || got.Reason != openfeature.StaticReason {
			t.Errorf("did=%q: value=%v reason=%q, want false/STATIC (kill switch beats allowlist+rollout)", did, got.Value, got.Reason)
		}
	}
}

func TestEnvProvider_AllowlistMatch(t *testing.T) {
	tgt := map[string]Targeting{"beta": {Rollout: 0, Allowlist: []string{"did:plc:pinned"}}}
	p := NewEnvProviderWithTargeting(nil, tgt)
	ctx := context.Background()

	// Allowlisted DID is on even with ROLLOUT=0 (rollout 0 is not a kill switch).
	if got := p.BooleanEvaluation(ctx, "beta", false, ctxWith("did:plc:pinned")); !got.Value || got.Reason != openfeature.TargetingMatchReason {
		t.Errorf("pinned: value=%v reason=%q, want true/TARGETING_MATCH", got.Value, got.Reason)
	}
	// Non-allowlisted DID with ROLLOUT=0 is off (empty percentage cohort).
	if got := p.BooleanEvaluation(ctx, "beta", false, ctxWith("did:plc:other")); got.Value {
		t.Errorf("other: value=%v, want false (rollout 0)", got.Value)
	}
}

func TestEnvProvider_RolloutBoundaries(t *testing.T) {
	ctx := context.Background()
	did := "did:plc:somebody"

	// rollout=100 -> everyone in; rollout=0 -> nobody in (no allowlist).
	in := NewEnvProviderWithTargeting(nil, map[string]Targeting{"beta": {Rollout: 100}})
	if got := in.BooleanEvaluation(ctx, "beta", false, ctxWith(did)); !got.Value || got.Reason != openfeature.SplitReason {
		t.Errorf("rollout 100: value=%v reason=%q, want true/SPLIT", got.Value, got.Reason)
	}
	out := NewEnvProviderWithTargeting(nil, map[string]Targeting{"beta": {Rollout: 0}})
	if got := out.BooleanEvaluation(ctx, "beta", false, ctxWith(did)); got.Value {
		t.Errorf("rollout 0: value=%v, want false", got.Value)
	}
}

// TestEnvProvider_RolloutCutoffIsExact ties the on/off boundary to the
// subject's actual bucket: at rollout = bucket the subject is OUT
// (bucket < rollout is false), at rollout = bucket+1 the subject is IN.
func TestEnvProvider_RolloutCutoffIsExact(t *testing.T) {
	ctx := context.Background()
	did := "did:plc:exactsubject"
	b := bucket("beta", did)

	atCutoff := NewEnvProviderWithTargeting(nil, map[string]Targeting{"beta": {Rollout: b}})
	if atCutoff.BooleanEvaluation(ctx, "beta", false, ctxWith(did)).Value {
		t.Errorf("rollout == bucket (%d): want OUT (bucket < rollout is false)", b)
	}
	if b < 100 {
		justIn := NewEnvProviderWithTargeting(nil, map[string]Targeting{"beta": {Rollout: b + 1}})
		if !justIn.BooleanEvaluation(ctx, "beta", false, ctxWith(did)).Value {
			t.Errorf("rollout == bucket+1 (%d): want IN", b+1)
		}
	}
}

func TestEnvProvider_RolloutNoTargetingKeyIsControl(t *testing.T) {
	p := NewEnvProviderWithTargeting(nil, map[string]Targeting{"beta": {Rollout: 50}})
	// No targeting key -> control side (off), never a random per-request flip.
	got := p.BooleanEvaluation(context.Background(), "beta", false, ctxWith(""))
	if got.Value || got.Reason != openfeature.SplitReason {
		t.Errorf("no key: value=%v reason=%q, want false/SPLIT (control)", got.Value, got.Reason)
	}
}

func TestBucket_DeterministicAndFlagKeyed(t *testing.T) {
	did := "did:plc:stable"
	first := bucket("flagA", did)
	for i := 0; i < 5; i++ {
		if bucket("flagA", did) != first {
			t.Error("bucket not deterministic for the same (flag, did)")
		}
	}
	for _, b := range []int{bucket("flagA", did), bucket("flagB", did)} {
		if b < 0 || b > 99 {
			t.Fatalf("bucket %d out of range 0..99", b)
		}
	}
	// Flag-keyed: two flags should not bucket every subject identically.
	differ := false
	for _, d := range []string{"did:plc:1", "did:plc:2", "did:plc:3", "did:plc:4", "did:plc:5"} {
		if bucket("flagA", d) != bucket("flagB", d) {
			differ = true
			break
		}
	}
	if !differ {
		t.Error("flagA and flagB bucket every sampled subject identically — not flag-keyed")
	}
}

// TestBucket_StableAcrossBinaries: bucketing is pure over (flag, did) with
// no process state, so relay and web compute the same bucket for a subject
// — the property that keeps a ramp consistent across both binaries.
func TestBucket_StableAcrossBinaries(t *testing.T) {
	did := "did:plc:crossbinary"
	relay := NewEnvProviderWithTargeting(nil, map[string]Targeting{"beta": {Rollout: 50}})
	web := NewEnvProviderWithTargeting(nil, map[string]Targeting{"beta": {Rollout: 50}})
	ctx := context.Background()
	if relay.BooleanEvaluation(ctx, "beta", false, ctxWith(did)).Value !=
		web.BooleanEvaluation(ctx, "beta", false, ctxWith(did)).Value {
		t.Error("relay and web resolved the same subject's ramp differently")
	}
}

func TestSnapshotWithTargeting_SurfacesRollout(t *testing.T) {
	// test_dynamic is consumed by both binaries; give it rollout config with
	// no explicit bool so the base resolution is the ramp control.
	tgt := map[string]Targeting{testDynamicFlag: {Rollout: 10, Allowlist: []string{"did:plc:a", "did:plc:b"}}}
	snap := SnapshotWithTargeting(BinaryRelay, Features{}, tgt)

	var found bool
	for _, r := range snap {
		if r.Key != testDynamicFlag {
			continue
		}
		found = true
		if r.Value {
			t.Error("ramped base value should be off (control)")
		}
		if r.Reason != reasonSplit {
			t.Errorf("reason = %q, want SPLIT", r.Reason)
		}
		if r.Rollout == nil || r.Rollout.Percent != 10 || r.Rollout.AllowlistCount != 2 {
			t.Errorf("rollout = %+v, want {10, 2}", r.Rollout)
		}
	}
	if !found {
		t.Fatal("test_dynamic not in relay snapshot")
	}
}

func TestSnapshotWithTargeting_ExplicitBoolIsStatic(t *testing.T) {
	// Explicit bool present -> STATIC, no rollout surfaced even if configured.
	tgt := map[string]Targeting{testDynamicFlag: {Rollout: 50}}
	snap := SnapshotWithTargeting(BinaryRelay, Features{testDynamicFlag: true}, tgt)
	for _, r := range snap {
		if r.Key == testDynamicFlag {
			if !r.Value || r.Reason != reasonStatic || r.Rollout != nil {
				t.Errorf("explicit bool: value=%v reason=%q rollout=%+v, want true/STATIC/nil", r.Value, r.Reason, r.Rollout)
			}
		}
	}
}
