// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import "testing"

func TestDownstreamSMTPRuntimeFileDoesNotRequireChangingLegacyConfig(t *testing.T) {
	path := writeTempConfig(t, `{"labelerURL":"https://labeler.example.test"}`)
	t.Setenv("COMAIL_DOWNSTREAM_SMTP_ROUTES_DIRECTORY", "/synthetic/routes")
	config, err := loadConfig(path)
	if err != nil || config.DownstreamSMTPRoutesDirectory != "/synthetic/routes" {
		t.Fatalf("runtime file: %+v %v", config, err)
	}
	t.Setenv("COMAIL_DOWNSTREAM_SMTP_ROUTES_DIRECTORY", "relative.json")
	if _, err := loadConfig(path); err == nil {
		t.Fatal("relative routing directory accepted")
	}
}

func TestDownstreamSMTPConfigRejectsAmbiguousOwnership(t *testing.T) {
	for _, input := range []string{
		`{"labelerURL":"https://labeler.example.test","downstreamSmtpRoutes":[{"domain":"comail.at","address":"127.0.0.1:2525","tlsServerName":"inbox.comail.at"},{"domain":"comail.at","address":"127.0.0.1:2526","tlsServerName":"inbox.comail.at"}]}`,
		`{"labelerURL":"https://labeler.example.test","downstreamSmtpRoutes":[{"domain":"atmos.email","address":"127.0.0.1:2525","tlsServerName":"inbox.comail.at"}]}`,
		`{"labelerURL":"https://labeler.example.test","downstreamSmtpRoutes":[{"domain":"COMAIL.AT","address":"127.0.0.1:2525","tlsServerName":"inbox.comail.at"}]}`,
		`{"labelerURL":"https://labeler.example.test","downstreamSmtpRoutes":[{"domain":"comail.at","address":"127.0.0.1:2525","tlsServerName":"inbox.comail.at","disableTLS":true}]}`,
	} {
		if _, err := loadConfig(writeTempConfig(t, input)); err == nil {
			t.Fatalf("accepted ambiguous downstream route: %s", input)
		}
	}
	config, err := loadConfig(writeTempConfig(t, `{"labelerURL":"https://labeler.example.test","downstreamSmtpRoutes":[{"domain":"comail.at","address":"127.0.0.1:2525","tlsServerName":"inbox.comail.at"}]}`))
	if err != nil || len(config.DownstreamSMTPRoutes) != 1 {
		t.Fatalf("valid route rejected: config=%+v err=%v", config, err)
	}
}
