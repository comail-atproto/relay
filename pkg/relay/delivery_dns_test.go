// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestDeliveryMXLookup_ImplicitHostOnlyWhenDomainExists(t *testing.T) {
	for _, tc := range []struct {
		name           string
		mxErr          error
		addresses      []net.IPAddr
		addressErr     error
		wantHostLookup bool
		wantError      bool
	}{
		{"no MX with address", &net.DNSError{IsNotFound: true}, []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}, nil, true, false},
		{"nonexistent domain", &net.DNSError{IsNotFound: true}, nil, &net.DNSError{IsNotFound: true}, true, true},
		{"MX timeout", &net.DNSError{IsTimeout: true}, nil, nil, false, true},
		{"canceled lookup", context.Canceled, nil, nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookedUpHost := false
			mx, err := lookupDeliveryMXWith(t.Context(), "destination.test",
				func(context.Context, string) ([]*net.MX, error) { return nil, tc.mxErr },
				func(context.Context, string) ([]net.IPAddr, error) {
					lookedUpHost = true
					return tc.addresses, tc.addressErr
				})
			if lookedUpHost != tc.wantHostLookup || (err != nil) != tc.wantError {
				t.Fatalf("host lookup=%t error=%v, want lookup=%t error=%t", lookedUpHost, err, tc.wantHostLookup, tc.wantError)
			}
			if !tc.wantError && len(mx) != 0 {
				t.Fatalf("implicit host lookup returned MX records: %+v", mx)
			}
			if tc.mxErr == context.Canceled && !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation was lost: %v", err)
			}
		})
	}
}

func TestDeliveryMXLookup_PreservesExplicitAndNullMX(t *testing.T) {
	for _, host := range []string{"mx.destination.test.", "."} {
		mx, err := lookupDeliveryMXWith(t.Context(), "destination.test",
			func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: host}}, nil },
			func(context.Context, string) ([]net.IPAddr, error) {
				t.Fatal("an explicit MX must not fall back to the host address")
				return nil, nil
			})
		if err != nil || len(mx) != 1 || mx[0].Host != host {
			t.Fatalf("MX records changed: %+v, %v", mx, err)
		}
	}
}
