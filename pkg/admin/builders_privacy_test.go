// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

func TestBuildersProjectsDeletionStateAndExportsExplicitColumns(t *testing.T) {
	t.Setenv("GDPR_ANON_SALT", strings.Repeat("s", 32))
	api, store := testAccountAPI(t)
	const did = "did:plc:privacy-owner"
	seedAliasMember(t, store, did, "owner.test")
	issuer, verifier, err := sessions.NewMemberKeyPair([]byte("synthetic-session-secret-0123456789"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api.SetBuildersAccess("scoped", verifier)
	proof, err := issuer.Issue(did, "owner.test", "", "browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/builders/v1/admin/account/member/"+did+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer scoped")
		req.Header.Set("X-Comail-Account-Session", proof)
		req.Header.Set("User-Agent", "browser")
		result := httptest.NewRecorder()
		api.ServeHTTP(result, req)
		return result
	}
	if w := call("POST", "/deletion", "{}"); w.Code != http.StatusForbidden {
		t.Fatalf("deletion write returned %d", w.Code)
	}
	if _, err := relaystoretest.CreateDeletionRequest(t.Context(), store, did, "test", time.Now(), 14*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	scheduled := call("GET", "/deletion", "")
	if scheduled.Code != http.StatusOK {
		t.Fatalf("deletion state returned %d", scheduled.Code)
	}
	var state struct {
		PendingDeletion bool
		CooldownEndsAt  string
	}
	if err := json.Unmarshal(scheduled.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if !state.PendingDeletion || state.CooldownEndsAt == "" {
		t.Fatalf("lost cancellation window: %+v", state)
	}
	member, err := store.GetMember(t.Context(), did)
	if err != nil || member == nil {
		t.Fatal("scheduling deleted account data")
	}
	exported := call("GET", "/data-export", "")
	if exported.Code != 200 || exported.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("export=%d", exported.Code)
	}
	archive, err := zip.NewReader(bytes.NewReader(exported.Body.Bytes()), int64(exported.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	foundMember, foundDomain := false, false
	for _, entry := range archive.File {
		reader, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		foundMember = foundMember || entry.Name == "member.json"
		foundDomain = foundDomain || entry.Name == "domains/owner.test.json"
		for _, field := range []string{"APIKeyHash", "DKIMRSAPriv", "DKIMEdPriv", "dkim_rsa_privkey"} {
			if bytes.Contains(data, []byte(field)) {
				t.Fatalf("export leaked %s", field)
			}
		}
	}
	if !foundMember || !foundDomain {
		t.Fatal("export lost owned account or domain")
	}
}
