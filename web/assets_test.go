// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"strings"
	"testing"
)

func TestPublicPageStylesAreEmbedded(t *testing.T) {
	for _, file := range []struct {
		name string
		read func(string) ([]byte, error)
		want string
	}{
		{"static/app.css", StaticFiles.ReadFile, "--bg:"},
		{"styles/public.css", StyleFiles.ReadFile, "--brand-background"},
	} {
		t.Run(file.name, func(t *testing.T) {
			data, err := file.read(file.name)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), file.want) {
				t.Fatalf("public stylesheet %s is missing %q", file.name, file.want)
			}
		})
	}
}
