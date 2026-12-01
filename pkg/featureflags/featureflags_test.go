// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

import (
	"testing"
	"time"
)

func TestParseFromSlice_AcceptsBoolFormats(t *testing.T) {
	cases := []struct {
		entry string
		key   string
		want  bool
	}{
		{"ATMOS_FEATURE_A=1", "a", true},
		{"ATMOS_FEATURE_B=0", "b", false},
		{"ATMOS_FEATURE_C=true", "c", true},
		{"ATMOS_FEATURE_D=false", "d", false},
		{"ATMOS_FEATURE_E=TRUE", "e", true},
		{"ATMOS_FEATURE_F=False", "f", false},
	}
	entries := make([]string, 0, len(cases))
	for _, c := range cases {
		entries = append(entries, c.entry)
	}
	f := ParseFromSlice(entries)
	for _, c := range cases {
		if got := f.IsEnabled(c.key); got != c.want {
			t.Errorf("entry %q: IsEnabled(%q) = %v, want %v", c.entry, c.key, got, c.want)
		}
	}
}

func TestParseFromSlice_LowercasesKey(t *testing.T) {
	f := ParseFromSlice([]string{"ATMOS_FEATURE_BILLING=true"})
	if !f.IsEnabled("billing") {
		t.Errorf("expected lowercase key 'billing' to be enabled: %#v", f)
	}
}

func TestParseFromSlice_IgnoresNonATMOSEnv(t *testing.T) {
	f := ParseFromSlice([]string{
		"PATH=/usr/bin",
		"ATMOS_FEATURE_X=true",
		"HOME=/root",
	})
	if len(f) != 1 || !f.IsEnabled("x") {
		t.Errorf("expected only ATMOS_FEATURE_X to be parsed, got %#v", f)
	}
}

func TestParseFromSlice_RejectsMalformedValueAsFalsePresent(t *testing.T) {
	f := ParseFromSlice([]string{"ATMOS_FEATURE_X=blarg"})
	// Spec: unparseable value → recorded false, but PRESENT (env var was set).
	if f.IsEnabled("x") {
		t.Errorf("malformed value should parse false, got true")
	}
	if _, present := f.Lookup("x"); !present {
		t.Errorf("malformed-but-set flag should be present in the map")
	}
}

func TestParseFromSlice_EmptySuffixIgnored(t *testing.T) {
	f := ParseFromSlice([]string{"ATMOS_FEATURE_=true"})
	if len(f) != 0 {
		t.Errorf("ATMOS_FEATURE_ with empty suffix must not insert a key, got %#v", f)
	}
}

func TestParseFromSlice_ReturnsNonNilEmpty(t *testing.T) {
	f := ParseFromSlice([]string{"UNRELATED=1"})
	if f == nil {
		t.Fatal("ParseFromSlice returned nil; want non-nil empty map")
	}
}

func TestIsEnabled_NilMapSafe(t *testing.T) {
	var f Features
	if f.IsEnabled("anything") {
		t.Error("nil map IsEnabled should be false")
	}
}

func TestLookup_DistinguishesUnsetFromFalse(t *testing.T) {
	f := ParseFromSlice([]string{"ATMOS_FEATURE_SET_FALSE=false"})

	if v, present := f.Lookup("set_false"); v != false || !present {
		t.Errorf("set-false flag: got value=%v present=%v, want value=false present=true", v, present)
	}
	if v, present := f.Lookup("never_set"); v != false || present {
		t.Errorf("unset flag: got value=%v present=%v, want value=false present=false", v, present)
	}
}

func TestLookup_NilMapSafe(t *testing.T) {
	var f Features
	if v, present := f.Lookup("x"); v || present {
		t.Errorf("nil map Lookup should be (false,false), got (%v,%v)", v, present)
	}
}

func TestRegistry_ContainsBothLiveFlags(t *testing.T) {
	byKey := map[string]Flag{}
	for _, fl := range Registry {
		byKey[fl.Key] = fl
	}
	pt, ok := byKey[testDynamicFlag]
	if !ok {
		t.Fatalf("registry missing %q", testDynamicFlag)
	}
	if pt.EnvVar != "ATMOS_FEATURE_TEST_DYNAMIC" {
		t.Errorf("test_dynamic env var = %q, want ATMOS_FEATURE_TEST_DYNAMIC", pt.EnvVar)
	}
	if !pt.ConsumedBy(BinaryRelay) || !pt.ConsumedBy(BinaryWeb) {
		t.Errorf("test_dynamic must be consumed by relay AND web, got %v", pt.Binaries)
	}

	// OAuth encryption is unconditional; its retired flag must stay absent.
	if _, ok := byKey["oauth_encryption"]; ok {
		t.Error("oauth_encryption must be removed from the registry (chainlink #862)")
	}
}

func TestRegistry_EnvVarsMatchKeys(t *testing.T) {
	// Every registry env var must lowercase-to its key, so a Snapshot
	// built from a real env actually finds the flag it claims to track.
	for _, fl := range Registry {
		f := ParseFromSlice([]string{fl.EnvVar + "=true"})
		if !f.IsEnabled(fl.Key) {
			t.Errorf("flag %q: env var %q does not resolve to key %q", fl.Key, fl.EnvVar, fl.Key)
		}
	}
}

func TestSnapshot_OnlyIncludesFlagsForBinary(t *testing.T) {
	web := Snapshot(BinaryWeb, ParseFromSlice(nil))
	for _, r := range web {
		if r.Key == "oauth_encryption" {
			t.Errorf("web snapshot must not include retired oauth_encryption flag")
		}
	}
	// web consumes test_dynamic, so it must appear.
	if !hasKey(web, testDynamicFlag) {
		t.Errorf("web snapshot missing %q", testDynamicFlag)
	}

	relay := Snapshot(BinaryRelay, ParseFromSlice(nil))
	if !hasKey(relay, testDynamicFlag) {
		t.Errorf("relay snapshot must include test_dynamic, got %v", relay)
	}
	for _, r := range relay {
		if r.Key == "oauth_encryption" {
			t.Errorf("relay snapshot must not include retired oauth_encryption flag")
		}
	}
}

func TestSnapshot_ReportsValueAndPresence(t *testing.T) {
	f := ParseFromSlice([]string{"ATMOS_FEATURE_TEST_DYNAMIC=true"})
	snap := Snapshot(BinaryRelay, f)

	var pt *Resolution
	for i := range snap {
		switch snap[i].Key {
		case testDynamicFlag:
			pt = &snap[i]
		}
	}
	if pt == nil || !pt.Value || !pt.Present {
		t.Errorf("test_dynamic resolution = %+v, want value=true present=true", pt)
	}
}

func TestReport_RoundTripsViaSnapshot(t *testing.T) {
	f := ParseFromSlice([]string{"ATMOS_FEATURE_TEST_DYNAMIC=false"})
	rep := Report{
		Binary:      BinaryWeb,
		Resolutions: Snapshot(BinaryWeb, f),
		ReportedAt:  time.Now().UTC(),
		Version:     "v0.0.0-test",
	}
	if rep.Binary != BinaryWeb {
		t.Fatalf("binary = %q", rep.Binary)
	}
	if !hasKey(rep.Resolutions, testDynamicFlag) {
		t.Errorf("web report missing test_dynamic")
	}
}

func hasKey(rs []Resolution, key string) bool {
	for _, r := range rs {
		if r.Key == key {
			return true
		}
	}
	return false
}
