// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOperatorAuthorityWithoutSessionVerifierDeniesEveryOperation(t *testing.T) {
	server, err := NewServer("operator", testToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	Register(server, "DeleteAccount", func(context.Context, struct{}) (struct{}, error) {
		calls++
		return struct{}{}, nil
	})
	for _, name := range []string{"Capabilities", "DeleteAccount"} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/operator/"+name, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+testToken)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			server.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("unconfigured operator authority returned %d", w.Code)
			}
		})
	}
	if calls != 0 {
		t.Fatalf("unconfigured authority performed %d mutations", calls)
	}
}
