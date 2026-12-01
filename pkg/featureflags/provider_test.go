// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

import (
	"context"
	"testing"

	"github.com/open-feature/go-sdk/openfeature"
)

// Call provider methods directly to isolate evaluations from the SDK singleton.

func TestEnvProvider_BooleanEvaluation_Present(t *testing.T) {
	p := NewEnvProvider(Features{"on_flag": true, "off_flag": false})
	ctx := context.Background()

	if got := p.BooleanEvaluation(ctx, "on_flag", false, nil); !got.Value || got.Reason != openfeature.StaticReason {
		t.Fatalf("on_flag: value=%v reason=%q, want true/STATIC", got.Value, got.Reason)
	}
	// Present-but-false must resolve STATIC (not DEFAULT): the env var was
	// set to false, which is a different fact from "unset".
	if got := p.BooleanEvaluation(ctx, "off_flag", true, nil); got.Value || got.Reason != openfeature.StaticReason {
		t.Fatalf("off_flag: value=%v reason=%q, want false/STATIC", got.Value, got.Reason)
	}
}

func TestEnvProvider_BooleanEvaluation_AbsentUsesDefault(t *testing.T) {
	p := NewEnvProvider(Features{"known": true})
	ctx := context.Background()

	// Absent key -> caller's default, DEFAULT reason.
	if got := p.BooleanEvaluation(ctx, "missing", true, nil); !got.Value || got.Reason != openfeature.DefaultReason {
		t.Fatalf("missing(default true): value=%v reason=%q, want true/DEFAULT", got.Value, got.Reason)
	}
	if got := p.BooleanEvaluation(ctx, "missing", false, nil); got.Value || got.Reason != openfeature.DefaultReason {
		t.Fatalf("missing(default false): value=%v reason=%q, want false/DEFAULT", got.Value, got.Reason)
	}
}

func TestEnvProvider_BooleanEvaluation_NilFeaturesSafe(t *testing.T) {
	p := NewEnvProvider(nil)
	got := p.BooleanEvaluation(context.Background(), "anything", false, nil)
	if got.Value || got.Reason != openfeature.DefaultReason {
		t.Fatalf("nil features: value=%v reason=%q, want false/DEFAULT", got.Value, got.Reason)
	}
}

func TestEnvProvider_NonBoolEvaluations_TypeMismatch(t *testing.T) {
	p := NewEnvProvider(Features{"f": true})
	ctx := context.Background()

	s := p.StringEvaluation(ctx, "f", "def", nil)
	if s.Value != "def" || s.Reason != openfeature.ErrorReason || s.Error() == nil {
		t.Errorf("string: value=%q reason=%q err=%v, want def/ERROR/non-nil", s.Value, s.Reason, s.Error())
	}
	fl := p.FloatEvaluation(ctx, "f", 1.5, nil)
	if fl.Value != 1.5 || fl.Reason != openfeature.ErrorReason || fl.Error() == nil {
		t.Errorf("float: value=%v reason=%q err=%v, want 1.5/ERROR/non-nil", fl.Value, fl.Reason, fl.Error())
	}
	i := p.IntEvaluation(ctx, "f", 7, nil)
	if i.Value != 7 || i.Reason != openfeature.ErrorReason || i.Error() == nil {
		t.Errorf("int: value=%v reason=%q err=%v, want 7/ERROR/non-nil", i.Value, i.Reason, i.Error())
	}
	o := p.ObjectEvaluation(ctx, "f", "obj", nil)
	if o.Value != "obj" || o.Reason != openfeature.ErrorReason || o.Error() == nil {
		t.Errorf("object: value=%v reason=%q err=%v, want obj/ERROR/non-nil", o.Value, o.Reason, o.Error())
	}
}

func TestEnvProvider_Metadata(t *testing.T) {
	if name := NewEnvProvider(nil).Metadata().Name; name != providerName {
		t.Fatalf("metadata name = %q, want %q", name, providerName)
	}
}

func TestEnabled_RegressionAgainstIsEnabled(t *testing.T) {
	f := Features{testDynamicFlag: true}
	Init(f)
	ctx := context.Background()
	empty := openfeature.EvaluationContext{}

	for _, key := range []string{testDynamicFlag, "unset_flag"} {
		want := f.IsEnabled(key)
		if got := Enabled(ctx, key, empty); got != want {
			t.Errorf("Enabled(%q)=%v, IsEnabled=%v — contextual path diverged from static", key, got, want)
		}
	}
}

func TestOn_MatchesIsEnabled(t *testing.T) {
	f := Features{testDynamicFlag: true}
	Init(f)
	ctx := context.Background()
	for _, key := range []string{testDynamicFlag, "unset_flag"} {
		if On(ctx, key) != f.IsEnabled(key) {
			t.Errorf("On(%q)=%v, IsEnabled=%v", key, On(ctx, key), f.IsEnabled(key))
		}
	}
}

func TestEnabledDetails_PreservesReason(t *testing.T) {
	Init(Features{"set_flag": true})
	ctx := context.Background()
	empty := openfeature.EvaluationContext{}

	if _, det, _ := EnabledDetails(ctx, "set_flag", empty); det.Reason != openfeature.StaticReason {
		t.Errorf("set_flag reason=%q, want STATIC", det.Reason)
	}
	if _, det, _ := EnabledDetails(ctx, "never_set", empty); det.Reason != openfeature.DefaultReason {
		t.Errorf("never_set reason=%q, want DEFAULT", det.Reason)
	}
}
