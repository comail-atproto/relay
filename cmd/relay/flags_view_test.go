// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

func TestRelayFlagViewerHandlerRequiresJSONFormat(t *testing.T) {
	h := relayFlagViewerHandler(func() []featureflags.Resolution { return nil })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/flags", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "/admin/flags?format=json") {
		t.Fatalf("missing JSON guidance: %s", rec.Body.String())
	}
}

func TestRelayFlagViewerHandlerRetainsRelayOnlyJSONContract(t *testing.T) {
	h := relayFlagViewerHandler(func() []featureflags.Resolution {
		return featureflags.Snapshot(featureflags.BinaryRelay, featureflags.Features{testDynamicFlag: true})
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/flags?format=json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var view flagViewModel
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	row := findRelayFlagRow(t, view, testDynamicFlag)
	if row.Relay == nil || !row.Relay.Value || row.Status != flagStatusRelayOnly {
		t.Fatalf("relay row = %+v, want live relay-only state", row)
	}
	if row.Web != nil || row.WebConsumes || row.WebReported || view.WebEverReported || view.WebStale || view.DivergentCount != 0 || view.AttentionCount != 0 {
		t.Fatalf("retired report state leaked into snapshot: %+v", view)
	}
}

func findRelayFlagRow(t *testing.T, view flagViewModel, key string) flagRow {
	t.Helper()
	for _, row := range view.Rows {
		if row.Key == key {
			return row
		}
	}
	t.Fatalf("row %q not found in %+v", key, view)
	return flagRow{}
}
