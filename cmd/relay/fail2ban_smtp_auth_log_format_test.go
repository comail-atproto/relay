// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"regexp"
	"testing"
)

// Reference SMTP AUTH lines must match the jail's three rejected credential
// reasons. These fixtures exercise the filter pattern, not live log emission.
func TestFail2banSMTPAuthLogFormat_MatchesProductionLine(t *testing.T) {
	// Replace fail2ban's <HOST> macro with an IPv4 capture for Go regexp.
	// The production filter uses the macro.
	const filterRegex = `^.*smtp\.auth: .* ip="(?P<host>\d+\.\d+\.\d+\.\d+)" success=false failure_reason=(bad_api_key|unknown_did|empty_credentials)`

	re, err := regexp.Compile(filterRegex)
	if err != nil {
		t.Fatalf("filter regex is malformed: %v", err)
	}

	cases := []struct {
		name     string
		line     string
		wantHost string
	}{
		{
			name:     "bad_api_key (smtp.go:290)",
			line:     `smtp.auth: did="did:plc:abcd1234" ip="203.0.113.42" success=false failure_reason=bad_api_key`,
			wantHost: "203.0.113.42",
		},
		{
			name:     "unknown_did (smtp.go:272)",
			line:     `smtp.auth: did="did:plc:fakedid" ip="198.51.100.7" success=false failure_reason=unknown_did`,
			wantHost: "198.51.100.7",
		},
		{
			name:     "empty_credentials (smtp.go:231)",
			line:     `smtp.auth: did="" ip="192.0.2.13" success=false failure_reason=empty_credentials`,
			wantHost: "192.0.2.13",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := re.FindStringSubmatch(tc.line)
			if m == nil {
				t.Fatalf("filter regex did not match production log line:\n  line=%q\n  regex=%q", tc.line, filterRegex)
			}
			gotHost := m[re.SubexpIndex("host")]
			if gotHost != tc.wantHost {
				t.Errorf("extracted host = %q, want %q", gotHost, tc.wantHost)
			}
		})
	}
}

// Do not match member restrictions or lookup failures: banning those
// addresses would lock out legitimate members or conceal an outage.
func TestFail2banSMTPAuthLogFormat_DoesNotMatchExcludedReasons(t *testing.T) {
	const filterRegex = `^.*smtp\.auth: .* ip="(?P<host>\d+\.\d+\.\d+\.\d+)" success=false failure_reason=(bad_api_key|unknown_did|empty_credentials)`
	re := regexp.MustCompile(filterRegex)

	excluded := []string{
		`smtp.auth: did="did:plc:real" ip="203.0.113.10" success=false failure_reason=suspended`,
		`smtp.auth: did="did:plc:real" ip="203.0.113.10" success=false failure_reason=pending_approval`,
		`smtp.auth: did="did:plc:real" ip="203.0.113.10" success=false failure_reason=lookup_error error=conn refused`,
		`smtp.auth: did="did:plc:real" ip="203.0.113.10" success=false failure_reason=lookup_smtperror code=451 msg="cold cache"`,
		`smtp.auth: did="did:plc:real" domain=example.com ip="203.0.113.10" success=false failure_reason=dns_verification error=missing`,
	}
	for _, line := range excluded {
		if re.MatchString(line) {
			t.Errorf("filter regex unexpectedly matched excluded line:\n  %s", line)
		}
	}
}

func TestFail2banSMTPAuthLogFormat_DoesNotMatchSuccessLine(t *testing.T) {
	const filterRegex = `^.*smtp\.auth: .* ip="(?P<host>\d+\.\d+\.\d+\.\d+)" success=false failure_reason=(bad_api_key|unknown_did|empty_credentials)`
	re := regexp.MustCompile(filterRegex)

	line := `smtp.auth: did="did:plc:real" domain=example.com ip="203.0.113.10" success=true`
	if re.MatchString(line) {
		t.Errorf("filter regex matched success line — would ban legitimate senders:\n  %s", line)
	}
}
