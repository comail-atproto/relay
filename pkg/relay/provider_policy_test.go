// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import "testing"

func TestClassifyProviderPolicyBlock(t *testing.T) {
	tests := []struct {
		name       string
		mxHost     string
		diagnostic string
		provider   string
		reason     string
		blocked    bool
	}{
		{
			name:       "Microsoft S3150 network block",
			mxHost:     "outlook-com.olc.protection.outlook.com.",
			diagnostic: "550 5.7.1 Messages from [198.51.100.77] weren't sent because part of their network is on our block list (S3150)",
			provider:   "microsoft",
			reason:     "s3150",
			blocked:    true,
		},
		{
			name:       "Microsoft banned sending IP",
			mxHost:     "example.mail.protection.outlook.com",
			diagnostic: "550 5.7.1 Service unavailable; Client host blocked. Access denied, banned sending IP",
			provider:   "microsoft",
			reason:     "banned_ip",
			blocked:    true,
		},
		{
			name:       "Microsoft banned sender IP",
			mxHost:     "protection.outlook.com",
			diagnostic: "550 5.7.511 Access denied, banned sender[198.51.100.77]",
			provider:   "microsoft",
			reason:     "banned_sender_ip",
			blocked:    true,
		},
		{
			name:       "copied Microsoft text on unrelated MX",
			mxHost:     "mx.receiver.example",
			diagnostic: "550 5.7.1 network is on our block list (S3150)",
		},
		{
			name:       "ordinary Microsoft unknown recipient",
			mxHost:     "outlook-com.olc.protection.outlook.com",
			diagnostic: "550 5.1.1 Recipient address rejected: User unknown",
		},
		{
			name:       "ambiguous Microsoft policy response",
			mxHost:     "outlook-com.olc.protection.outlook.com",
			diagnostic: "550 5.7.1 Message rejected for policy reasons",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, reason, blocked := classifyProviderPolicyBlock(tt.mxHost, tt.diagnostic)
			if provider != tt.provider || reason != tt.reason || blocked != tt.blocked {
				t.Fatalf("classifyProviderPolicyBlock() = %q, %q, %v; want %q, %q, %v",
					provider, reason, blocked, tt.provider, tt.reason, tt.blocked)
			}
		})
	}
}
