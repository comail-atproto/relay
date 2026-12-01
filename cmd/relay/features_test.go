// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

func TestFeatures_IsEnabled_DefaultsFalse(t *testing.T) {
	f := Features{}
	for _, name := range []string{"billing", "experimental_x", "anything"} {
		if f.IsEnabled(name) {
			t.Errorf("empty Features.IsEnabled(%q) = true, want false", name)
		}
	}
}

func TestFeatures_IsEnabled_TrueWhenSet(t *testing.T) {
	f := Features{"billing": true, "off_flag": false}
	if !f.IsEnabled("billing") {
		t.Error("Features{billing:true}.IsEnabled(billing) = false, want true")
	}
	if f.IsEnabled("off_flag") {
		t.Error("Features{off_flag:false}.IsEnabled(off_flag) = true, want false")
	}
}

func TestFeatures_IsEnabled_NilMapSafe(t *testing.T) {
	var f Features // nil
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("nil Features.IsEnabled panicked: %v", r)
		}
	}()
	if f.IsEnabled("billing") {
		t.Error("nil Features.IsEnabled(billing) = true, want false")
	}
}

func TestFeatures_ParseFromEnv_LowercasesKey(t *testing.T) {
	f := featureflags.ParseFromSlice([]string{"ATMOS_FEATURE_BILLING=true"})
	if !f.IsEnabled("billing") {
		t.Errorf("ATMOS_FEATURE_BILLING=true should map to features[\"billing\"]=true; got %#v", f)
	}
	if _, present := f["BILLING"]; present {
		t.Errorf("uppercase key BILLING should not be stored alongside lowercase: %#v", f)
	}
}

func TestFeatures_ParseFromEnv_AcceptsBoolFormats(t *testing.T) {
	cases := []struct {
		entry string
		key   string
		want  bool
	}{
		{"ATMOS_FEATURE_A=1", "a", true},
		{"ATMOS_FEATURE_B=t", "b", true},
		{"ATMOS_FEATURE_C=T", "c", true},
		{"ATMOS_FEATURE_D=TRUE", "d", true},
		{"ATMOS_FEATURE_E=True", "e", true},
		{"ATMOS_FEATURE_F=true", "f", true},
		{"ATMOS_FEATURE_G=0", "g", false},
		{"ATMOS_FEATURE_H=f", "h", false},
		{"ATMOS_FEATURE_I=FALSE", "i", false},
		{"ATMOS_FEATURE_J=False", "j", false},
		{"ATMOS_FEATURE_K=false", "k", false},
	}
	entries := make([]string, 0, len(cases))
	for _, c := range cases {
		entries = append(entries, c.entry)
	}
	f := featureflags.ParseFromSlice(entries)
	for _, c := range cases {
		got := f.IsEnabled(c.key)
		if got != c.want {
			t.Errorf("entry %q: IsEnabled(%q) = %v, want %v", c.entry, c.key, got, c.want)
		}
	}
}

func TestFeatures_ParseFromEnv_IgnoresNonATMOSEnv(t *testing.T) {
	f := featureflags.ParseFromSlice([]string{
		"PATH=/usr/bin",
		"HOME=/home/x",
		"OTHER_VAR=true",
		"ADMIN_TOKEN=secret",
		"ATMOS_SKIP_DATA_MIGRATIONS=1", // different ATMOS_ prefix, must not match
		"FEATURE_BILLING=true",         // missing ATMOS_ prefix, must not match
		"ATMOS_FEATURE_BILLING=true",   // the only one that should land
	})
	if !f.IsEnabled("billing") {
		t.Errorf("expected billing=true from ATMOS_FEATURE_BILLING=true; got %#v", f)
	}
	for _, leak := range []string{"path", "home", "other_var", "admin_token", "skip_data_migrations", "feature_billing"} {
		if _, present := f[leak]; present {
			t.Errorf("non-ATMOS_FEATURE_ entry leaked into Features as %q: %#v", leak, f)
		}
	}
	if got, want := len(f), 1; got != want {
		t.Errorf("Features should contain exactly 1 entry; got %d (%#v)", got, f)
	}
}

func TestFeatures_ParseFromEnv_RejectsMalformed(t *testing.T) {
	f := featureflags.ParseFromSlice([]string{
		"ATMOS_FEATURE_=true",         // empty name is ignored
		"ATMOS_FEATURE_BILLING=blarg", // unparseable bool is false
		"ATMOS_FEATURE_OTHER=",        // empty value is false
	})
	if _, present := f[""]; present {
		t.Errorf("empty-name entry leaked into Features: %#v", f)
	}
	if f.IsEnabled("billing") {
		t.Errorf("ATMOS_FEATURE_BILLING=blarg should be false; got %#v", f)
	}
	if f.IsEnabled("other") {
		t.Errorf("ATMOS_FEATURE_OTHER= (empty value) should be false; got %#v", f)
	}
}

func TestFeatures_ParseFromEnv_ReturnsNonNilEmpty(t *testing.T) {
	f := featureflags.ParseFromSlice([]string{"UNRELATED=1"})
	if f == nil {
		t.Fatal("parseFeaturesFromSlice returned nil; want non-nil empty map")
	}
	if len(f) != 0 {
		t.Errorf("expected empty map; got %#v", f)
	}
}

func TestFeatures_ParseFromEnv_EntryWithoutEquals(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("parseFeaturesFromSlice panicked on malformed entry: %v", r)
		}
	}()
	f := featureflags.ParseFromSlice([]string{"ATMOS_FEATURE_BILLING"})
	if len(f) != 0 {
		t.Errorf("entry without '=' should be ignored; got %#v", f)
	}
}

func TestFeatures_LoadFromProcessEnv(t *testing.T) {
	t.Setenv("ATMOS_FEATURE_BILLING", "true")
	f := featureflags.LoadFromEnv()
	if !f.IsEnabled("billing") {
		t.Errorf("loadFeaturesFromEnv did not pick up t.Setenv'd ATMOS_FEATURE_BILLING=true: %#v", f)
	}
}
