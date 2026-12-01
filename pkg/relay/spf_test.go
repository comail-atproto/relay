// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"fmt"
	"testing"
)

// mockSPFResolver returns pre-configured TXT records for testing.
type mockSPFResolver struct {
	records map[string][]string
	err     error
}

func (m *mockSPFResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if m.err != nil {
		return nil, m.err
	}
	recs, ok := m.records[name]
	if !ok {
		return nil, fmt.Errorf("no records for %s", name)
	}
	return recs, nil
}

func TestSPFCheckAlignmentWithInclude(t *testing.T) {
	resolver := &mockSPFResolver{
		records: map[string][]string{
			"example.com": {"v=spf1 include:atmos.email ~all"},
		},
	}
	sc := NewSPFChecker("atmos.email", "", resolver)

	result := sc.CheckAlignment(context.Background(), "example.com")
	if !result.Aligned {
		t.Errorf("expected aligned, got failures: %v", result.Failures)
	}
}

func TestSPFCheckAlignmentWithIP(t *testing.T) {
	resolver := &mockSPFResolver{
		records: map[string][]string{
			"example.com": {"v=spf1 ip4:203.0.113.77 ~all"},
		},
	}
	sc := NewSPFChecker("atmos.email", "203.0.113.77", resolver)

	result := sc.CheckAlignment(context.Background(), "example.com")
	if !result.Aligned {
		t.Errorf("expected aligned, got failures: %v", result.Failures)
	}
}

func TestSPFCheckAlignmentMissingInclude(t *testing.T) {
	resolver := &mockSPFResolver{
		records: map[string][]string{
			"example.com": {"v=spf1 include:otherprovider.com ~all"},
		},
	}
	sc := NewSPFChecker("atmos.email", "203.0.113.77", resolver)

	result := sc.CheckAlignment(context.Background(), "example.com")
	if result.Aligned {
		t.Error("expected not aligned")
	}
	if len(result.Failures) == 0 {
		t.Error("expected failure messages with guidance")
	}
}

func TestSPFCheckAlignmentNoSPFRecord(t *testing.T) {
	resolver := &mockSPFResolver{
		records: map[string][]string{
			"example.com": {"google-site-verification=abc123"},
		},
	}
	sc := NewSPFChecker("atmos.email", "", resolver)

	result := sc.CheckAlignment(context.Background(), "example.com")
	if result.Aligned {
		t.Error("expected not aligned")
	}
	if len(result.Failures) < 2 {
		t.Errorf("expected guidance in failures, got: %v", result.Failures)
	}
}

func TestSPFCheckAlignmentDNSError(t *testing.T) {
	resolver := &mockSPFResolver{
		err: fmt.Errorf("DNS timeout"),
	}
	sc := NewSPFChecker("atmos.email", "", resolver)

	result := sc.CheckAlignment(context.Background(), "example.com")
	if result.Aligned {
		t.Error("expected not aligned on DNS error")
	}
}

func TestSPFCheckAlignmentNoRecordsForDomain(t *testing.T) {
	resolver := &mockSPFResolver{
		records: map[string][]string{},
	}
	sc := NewSPFChecker("atmos.email", "", resolver)

	result := sc.CheckAlignment(context.Background(), "nodns.example.com")
	if result.Aligned {
		t.Error("expected not aligned for missing domain")
	}
}

func TestSPFCheckAlignmentMultipleTXTRecords(t *testing.T) {
	resolver := &mockSPFResolver{
		records: map[string][]string{
			"example.com": {
				"google-site-verification=abc123",
				"v=spf1 include:atmos.email include:_spf.google.com ~all",
			},
		},
	}
	sc := NewSPFChecker("atmos.email", "", resolver)

	result := sc.CheckAlignment(context.Background(), "example.com")
	if !result.Aligned {
		t.Errorf("expected aligned, got failures: %v", result.Failures)
	}
}

func TestSPFCheckAlignmentIPWithoutConfiguredIP(t *testing.T) {
	// Relay IP not configured — should not match ip4 mechanism
	resolver := &mockSPFResolver{
		records: map[string][]string{
			"example.com": {"v=spf1 ip4:203.0.113.77 ~all"},
		},
	}
	sc := NewSPFChecker("atmos.email", "", resolver) // no relay IP

	result := sc.CheckAlignment(context.Background(), "example.com")
	if result.Aligned {
		t.Error("expected not aligned when relay IP is not configured")
	}
}
