// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLabelerJetstreamSelection(t *testing.T) {
	for _, tc := range []struct {
		name, input, wantURL string
		wantErr              bool
	}{
		{"public default", "{}", "wss://jetstream1.us-east.bsky.network/subscribe", false},
		{"explicit off", `{"jetstreamURL":"off"}`, "off", false},
		{"private requires selection", `{"privateFixture":{}}`, "", true},
		{"private rejects public destination", `{"jetstreamURL":"wss://jetstream1.us-east.bsky.network/subscribe","privateFixture":{"handleDomain":"example.com"}}`, "", true},
		{"private feed", `{"jetstreamURL":"wss://jetstream.example.com/subscribe","privateFixture":{"handleDomain":"example.com"}}`, "wss://jetstream.example.com/subscribe", false},
		{"private explicit off", `{"jetstreamURL":"off","privateFixture":{}}`, "off", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Load: %v, want error %t", err, tc.wantErr)
			}
			if err == nil && cfg.JetstreamURL != tc.wantURL {
				t.Errorf("JetstreamURL = %q, want %q", cfg.JetstreamURL, tc.wantURL)
			}
		})
	}
}
