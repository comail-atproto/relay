// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import "testing"

func TestValidateAttestation(t *testing.T) {
	tests := []struct {
		name      string
		did       string
		domain    string
		selectors []string
		wantErr   bool
	}{
		{
			name:      "valid did:plc",
			did:       "did:plc:aaaaaaaaaaaaaaaausr5t3g2",
			domain:    "example.com",
			selectors: []string{"default"},
		},
		{
			name:      "valid did:web",
			did:       "did:web:example.com",
			domain:    "example.com",
			selectors: []string{"sel1", "sel2"},
		},
		{
			name:      "did:web with port encoding",
			did:       "did:web:example.com%3A8080",
			domain:    "example.com",
			selectors: []string{"default"},
		},
		{
			name:      "invalid DID format",
			did:       "not-a-did",
			domain:    "example.com",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "empty DID",
			did:       "",
			domain:    "example.com",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "DID with spaces",
			did:       "did:plc:abc 123",
			domain:    "example.com",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "did:plc too short",
			did:       "did:plc:tooshort",
			domain:    "example.com",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "did:plc with uppercase",
			did:       "did:plc:Z72I7HDYNMK6R22Z27H6TVUR",
			domain:    "example.com",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "did:plc with percent encoding",
			did:       "did:plc:%2f%2f%2f%2f%2f%2f%2f%2f",
			domain:    "example.com",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "did:plc with invalid base32 chars",
			did:       "did:plc:abc123def890ghijklmnopqr",
			domain:    "example.com",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "empty domain",
			did:       "did:plc:abc123",
			domain:    "",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "domain too long",
			did:       "did:plc:abc123",
			domain:    string(make([]byte, 254)),
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "domain with path",
			did:       "did:plc:abc123",
			domain:    "example.com/evil",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "punycode IDN domain",
			did:       "did:plc:aaaaaaaaaaaaaaaa5c5sb7up",
			domain:    "koehn.xn--q9jyb4c",
			selectors: []string{"atmos20260517r", "atmos20260517e"},
		},
		{
			name:      "punycode TLD only",
			did:       "did:plc:aaaaaaaaaaaaaaaausr5t3g2",
			domain:    "example.xn--q9jyb4c",
			selectors: []string{"default"},
		},
		{
			name:      "TLD ending in hyphen rejected",
			did:       "did:plc:abc123",
			domain:    "example.co-",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "TLD starting with digit rejected",
			did:       "did:plc:abc123",
			domain:    "example.0com",
			selectors: []string{"default"},
			wantErr:   true,
		},
		{
			name:      "no selectors",
			did:       "did:plc:abc123",
			domain:    "example.com",
			selectors: []string{},
			wantErr:   true,
		},
		{
			name:      "nil selectors",
			did:       "did:plc:abc123",
			domain:    "example.com",
			selectors: nil,
			wantErr:   true,
		},
		{
			name:      "too many selectors",
			did:       "did:plc:abc123",
			domain:    "example.com",
			selectors: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"},
			wantErr:   true,
		},
		{
			name:      "empty selector",
			did:       "did:plc:abc123",
			domain:    "example.com",
			selectors: []string{""},
			wantErr:   true,
		},
		{
			name:      "selector with dots",
			did:       "did:plc:abc123",
			domain:    "example.com",
			selectors: []string{"sel.evil"},
			wantErr:   true,
		},
		{
			name:      "selector with slash",
			did:       "did:plc:abc123",
			domain:    "example.com",
			selectors: []string{"sel/evil"},
			wantErr:   true,
		},
		{
			name:      "selector too long",
			did:       "did:plc:abc123",
			domain:    "example.com",
			selectors: []string{string(make([]byte, 64))},
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateAttestation(tt.did, tt.domain, tt.selectors)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateAttestation() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
