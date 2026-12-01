// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/comail-relay/internal/relaytestdb"
	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
	"github.com/golang-jwt/jwt/v5"
)

// TestAccountsConsoleProcessAgainstRelayAPI exercises the separately built
// Accounts executable against Relay's real APIs and a disposable database.
// Set COMAIL_ACCOUNTS_TEST_BINARY to the local Accounts build to run it.
func TestAccountsConsoleProcessAgainstRelayAPI(t *testing.T) {
	binary := os.Getenv("COMAIL_ACCOUNTS_TEST_BINARY")
	if binary == "" {
		t.Skip("requires independently built Accounts executable")
	}
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "legacy.sqlite")
	accountsPath := filepath.Join(dir, "accounts.sqlite")
	legacy, err := relaytestdb.OpenLegacyAccountSource(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	importAccounts := exec.CommandContext(t.Context(), binary, "import-relay", "--source", legacyPath, "--destination", accountsPath)
	if output, err := importAccounts.CombinedOutput(); err != nil {
		t.Fatalf("prepare Accounts database: %v\n%s", err, output)
	}
	piiKey := relaystore.PIIKey(bytes.Repeat([]byte{7}, 32))
	store, err := relaystoretest.OpenPathWithOptions(t, filepath.Join(dir, "relay.sqlite"), piiKey, relaystore.StoreOptions{AccountsDatabasePath: accountsPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	api := admin.NewComplete(store, "current-admin", "relay.example.test", nil, nil)
	const did = "did:plc:accounts-integration"
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, HourlyLimit: 100, DailyLimit: 1000, ContactEmail: "owner@example.test", EmailVerified: true, CreatedAt: now.Add(-30 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	keys, err := relay.GenerateDKIMKeys("integration")
	if err != nil {
		t.Fatal(err)
	}
	rsa, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := x509.MarshalPKCS8PrivateKey(keys.EdPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{DID: did, Domain: "owner.test", APIKeyHash: []byte("private-hash"), DKIMSelector: keys.Selector, DKIMRSAPriv: rsa, DKIMEdPriv: ed, CreatedAt: now.Add(-30 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	secret := []byte("synthetic-session-secret-0123456789")
	issuer, verifier, err := sessions.NewMemberKeyPair(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	scoped := admin.BuildersAPIToken("current-admin")
	api.SetBuildersAccess(scoped, verifier)
	api.SetAccountsOrigin("https://build.example")
	membershipSecret := []byte("synthetic-membership-secret-0123456789")
	api.SetBuildersMembershipSecret(membershipSecret)
	api.SetConsoleDomainDependencies(admin.ConsoleDomainDependencies{DKIMDNSCheck: func(context.Context, string, *relay.DKIMKeys) *relay.DKIMDNSResult {
		return &relay.DKIMDNSResult{RSAMatch: true, EdMatch: true}
	}})
	mux := http.NewServeMux()
	mux.Handle("/", api)
	relayServer := httptest.NewServer(mux)
	defer relayServer.Close()
	tokenFile := filepath.Join(dir, "relay-token")
	if err := os.WriteFile(tokenFile, []byte(scoped), 0600); err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(sessions.MemberPublicKey(secret))
	if err != nil {
		t.Fatal(err)
	}
	publicFile := filepath.Join(dir, "member-public.pem")
	if err := os.WriteFile(publicFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}), 0644); err != nil {
		t.Fatal(err)
	}
	frontend := filepath.Join(dir, "frontend")
	if err := os.MkdirAll(filepath.Join(frontend, "account", "console"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(frontend, "account", "console", "index.html"), []byte("<!doctype html><title>Accounts fixture</title>"), 0600); err != nil {
		t.Fatal(err)
	}
	serviceTokenFile := filepath.Join(dir, "accounts-service-token")
	if err := os.WriteFile(serviceTokenFile, []byte(admin.AccountsServiceToken("current-admin")), 0600); err != nil {
		t.Fatal(err)
	}
	writeFixture := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	signingKey, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	config := map[string]string{
		"verificationStateDirectory":   filepath.Join(dir, "verification"),
		"accountsServiceTokenFile":     serviceTokenFile,
		"adminAPIURL":                  relayServer.URL,
		"adminTokenFile":               tokenFile,
		"sessionVerificationKeyFile":   publicFile,
		"buildConsoleBaseUrl":          "https://build.example",
		"siteBaseURL":                  "https://site.example",
		"buildersFrontendDistDir":      frontend,
		"accountDatabasePath":          accountsPath,
		"accountPIIKeyFile":            writeFixture("pii-key", []byte(hex.EncodeToString(piiKey))),
		"buildersMembershipSecretFile": writeFixture("membership-key", membershipSecret),
		"sessionSecretFile":            writeFixture("session-secret", []byte(base64.StdEncoding.EncodeToString(secret))),
		"oauthDEKKeyringFile":          writeFixture("oauth-dek", []byte(strings.Repeat("01", 32))),
		"oauthClientSigningKeyFile":    writeFixture("oauth-signing", []byte(signingKey.Multibase())),
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "accounts.json")
	if err := os.WriteFile(configPath, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	reservation.Close()
	process := exec.Command(binary, "-listen="+address, "-config="+configPath)
	logs, err := os.Create(filepath.Join(dir, "accounts.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	process.Stdout = logs
	process.Stderr = logs
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		process.Process.Signal(os.Interrupt)
		if err := process.Wait(); err != nil {
			t.Errorf("Accounts shutdown: %v", err)
		}
	})
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := "http://" + address
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, err := client.Get(base + "/healthz")
		if err == nil {
			response.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			data, _ := os.ReadFile(logs.Name())
			t.Fatalf("Accounts did not start: %s", data)
		}
		time.Sleep(20 * time.Millisecond)
	}
	proof, err := issuer.Issue(did, "owner.test", "", "integration-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body, session string) (int, []byte) {
		request, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "build.example"
		request.Header.Set("Origin", "https://build.example")
		request.Header.Set("User-Agent", "integration-browser")
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if session != "" {
			request.AddCookie(&http.Cookie{Name: "atmos_account_session", Value: session})
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, data
	}

	// Accounts serves its own OAuth metadata.
	status, data := call("GET", "/oauth-client-metadata.json", "", "")
	if status != http.StatusOK || !bytes.Contains(data, []byte(`"client_id":"https://build.example/oauth-client-metadata.json"`)) {
		t.Fatalf("OAuth metadata: %d %s", status, data)
	}
	// Inbox membership uses its dedicated assertion, never an account cookie.
	assertion, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer: "comail-bulwark", Audience: jwt.ClaimStrings{"comail-builders-membership"}, Subject: did,
		IssuedAt: jwt.NewNumericDate(time.Now()), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	}).SignedString(membershipSecret)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodGet, base+"/api/v1/inbox/builders-membership?did=did:plc:foreign", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "build.example"
	request.Header.Set("Authorization", "Bearer "+assertion)
	membershipResponse, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	membershipBody, err := io.ReadAll(membershipResponse.Body)
	membershipResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var membership map[string]json.RawMessage
	if membershipResponse.StatusCode != http.StatusOK || json.Unmarshal(membershipBody, &membership) != nil || len(membership) != 2 || string(membership["did"]) != `"`+did+`"` || string(membership["enrolled"]) != "true" || membershipResponse.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("membership: %d %s", membershipResponse.StatusCode, membershipBody)
	}
	status, data = call("GET", "/api/v1/inbox/builders-membership", "", proof)
	if status != http.StatusUnauthorized {
		t.Fatalf("account cookie authenticated membership: %d %s", status, data)
	}
	status, data = call("GET", "/api/v1/account", "", proof)
	if status != 200 {
		t.Fatalf("real account API returned%d: %s", status, data)
	}
	var account struct {
		DID, Status string
		DomainCap   int
		Domains     []struct{ Domain string }
		Safety      *admin.MemberSafetyStatus
	}
	if err := json.Unmarshal(data, &account); err != nil {
		t.Fatal(err)
	}
	if account.DID != did || account.Status != "active" || account.DomainCap != 1 || len(account.Domains) != 1 || account.Domains[0].Domain != "owner.test" || account.Safety == nil || !account.Safety.SendingAllowed {
		t.Fatalf("lost account projection: %+v", account)
	}
	status, data = call("GET", "/api/v1/account/domains/owner.test", "", proof)
	var domain struct{ DKIMRSARecord, DKIMEdRecord string }
	if err := json.Unmarshal(data, &domain); err != nil {
		t.Fatal(err)
	}
	if status != 200 || domain.DKIMRSARecord != keys.RSADNSRecord() || domain.DKIMEdRecord != keys.EdDNSRecord() {
		t.Fatalf("real domain projection failed: %d", status)
	}
	for _, name := range []string{"PRIVATE KEY", "DKIMRSAPriv", "DKIMEdPriv", "private-hash"} {
		if bytes.Contains(data, []byte(name)) {
			t.Fatalf("leaked %s", name)
		}
	}
	status, data = call("POST", "/api/v1/account/api-keys", `{"name":"integration","scopeDomain":"owner.test"}`, proof)
	if status != 201 && status != 200 {
		t.Fatalf("key creation: %d %s", status, data)
	}
	var createdKey struct{ ID, APIKey string }
	if err := json.Unmarshal(data, &createdKey); err != nil || createdKey.ID == "" || createdKey.APIKey == "" {
		t.Fatalf("missing one-time key: %v", err)
	}
	activeKeys, err := store.ListActiveAPIKeys(t.Context(), did)
	if err != nil || len(activeKeys) != 1 {
		t.Fatalf("active keys: count=%d error=%v", len(activeKeys), err)
	}
	if !relay.VerifyAPIKey(createdKey.APIKey, activeKeys[0].KeyHash) {
		t.Fatal("created key cannot authenticate against Relay's stored hash")
	}
	status, data = call("GET", "/api/v1/account/api-keys", "", proof)
	if status != 200 || bytes.Contains(data, []byte(createdKey.APIKey)) || bytes.Contains(data, activeKeys[0].KeyHash) {
		t.Fatalf("key list status=%d or leaked secret/hash", status)
	}
	revokeBody, _ := json.Marshal(map[string]string{"id": createdKey.ID})
	status, data = call("POST", "/api/v1/account/api-keys/revoke", string(revokeBody), proof)
	if status != 204 {
		t.Fatalf("key revoke: %d %s", status, data)
	}
	activeKeys, err = store.ListActiveAPIKeys(t.Context(), did)
	if err != nil || len(activeKeys) != 0 {
		t.Fatalf("revoked key still active: count=%d error=%v", len(activeKeys), err)
	}
	status, data = call("POST", "/api/v1/account/aliases", `{"localpart":"hello","domain":"owner.test","target":"forward@example.test"}`, proof)
	if status != 201 && status != 200 {
		t.Fatalf("alias create: %d %s", status, data)
	}
	aliases, err := store.ListAliasesByMember(t.Context(), did)
	if err != nil || len(aliases) != 1 || aliases[0].TargetEmail != "forward@example.test" || !aliases[0].Enabled {
		t.Fatalf("alias forwarding setting did not reach Relay: count=%d error=%v", len(aliases), err)
	}

	status, data = call("POST", "/api/v1/account/webhooks", `{"url":"https://example.com/hook"}`, proof)
	if status != 201 {
		t.Fatalf("webhook create: %d %s", status, data)
	}
	status, data = call("GET", "/api/v1/account/webhooks", "", proof)
	if status != 200 || bytes.Contains(data, []byte(`"secret"`)) {
		t.Fatalf("webhook list: %d %s", status, data)
	}
	for _, flow := range []sessions.FlowType{sessions.FlowOperator, sessions.FlowInboxSignup, sessions.FlowConsoleHandoff} {
		wrong, err := issuer.Issue(did, "owner.test", "", "integration-browser", flow)
		if err != nil {
			t.Fatal(err)
		}
		if status, _ := call("GET", "/api/v1/account", "", wrong); status != 401 {
			t.Fatalf("%s authenticated Accounts: %d", flow, status)
		}
	}
	// A fresh OAuth-proven member completes contact verification through the
	// Accounts service. Inspect the notification in Relay’s queue.
	const freshDID = "did:plc:aaaaaaaaaaaaaaaas75hjk3n"
	freshProof, err := issuer.Issue(freshDID, "fresh.example", "", "integration-browser", sessions.FlowEnrollAuth)
	if err != nil {
		t.Fatal(err)
	}
	status, data = call("POST", "/api/v1/account/email", `{"email":"fresh@example.test","termsAccepted":true}`, freshProof)
	if status != 200 {
		t.Fatalf("fresh signup: %d %s", status, data)
	}
	member, err := store.GetMember(t.Context(), freshDID)
	if err != nil || member == nil || member.EmailVerified || member.ContactEmail != "fresh@example.test" {
		t.Fatalf("unverified member = %+v, %v", member, err)
	}
	queued, err := store.ClaimPendingNotifications(t.Context(), time.Now().Unix(), 100)
	if err != nil {
		t.Fatal(err)
	}
	verifyURL := ""
	for _, notification := range queued {
		if notification.Kind == relaystore.NotificationKindAccountsMessage {
			message, err := store.AccountsMessage(notification)
			if err != nil {
				t.Fatal(err)
			}
			if message.To == "fresh@example.test" {
				for _, field := range strings.Fields(message.Text) {
					if strings.HasPrefix(field, "https://build.example/verify-email?") {
						verifyURL = field
					}
				}
			}
		}
	}
	parsed, err := url.Parse(verifyURL)
	if err != nil || parsed.Host != "build.example" || parsed.Query().Get("token") == "" {
		t.Fatalf("missing Accounts verification link: %v", err)
	}
	// Mail scanners and prefetchers must not apply the pending contact.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		request, _ := http.NewRequest(method, base+parsed.RequestURI(), nil)
		request.Host = "build.example"
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(io.LimitReader(response.Body, 128<<10))
		response.Body.Close()
		member, err := store.GetMember(t.Context(), freshDID)
		if err != nil || member == nil || member.EmailVerified || response.StatusCode != 200 || len(response.Cookies()) != 0 {
			t.Fatal("scanner applied contact verification or issued a session")
		}
		if method == http.MethodGet && !strings.Contains(string(body), `action="/verify-email"`) {
			t.Fatal("missing explicit confirmation form")
		}
		if method == http.MethodHead && len(body) != 0 {
			t.Fatal("HEAD returned a confirmation body")
		}
	}
	verify := func() *http.Response {
		request, err := http.NewRequest("POST", base+parsed.Path, strings.NewReader(parsed.Query().Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "build.example"
		request.Header.Set("User-Agent", "integration-browser")
		request.Header.Set("Origin", "https://build.example")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response
	}
	verified := verify()
	if verified.StatusCode != 303 || verified.Header.Get("Location") != "/" {
		t.Fatalf("verification status=%d location=%q", verified.StatusCode, verified.Header.Get("Location"))
	}
	if len(verified.Cookies()) != 0 {
		t.Fatal("email verification created a browser session")
	}
	if status, _ := call("GET", "/api/v1/me", "", ""); status != http.StatusUnauthorized {
		t.Fatalf("anonymous email recipient gained account access: %d", status)
	}
	if status, _ := call("GET", "/api/v1/account/email", "", freshProof); status != http.StatusOK {
		t.Fatalf("existing OAuth session stopped working after verification: %d", status)
	}
	if repeated := verify(); len(repeated.Cookies()) != 0 {
		t.Fatal("replayed verification link issued another session")
	}
	member, err = store.GetMember(t.Context(), freshDID)
	if err != nil || member == nil || !member.EmailVerified {
		t.Fatalf("verification was not stored: %+v %v", member, err)
	}
	// Foreign ownership remains enforced by Relay even behind the console.
	if status, _ := call("GET", "/api/v1/account/domains/owner.test", "", freshProof); status != 404 {
		t.Fatalf("foreign domain read: %d", status)
	}
	// Reset through Accounts while retaining its process and durable records.
	// Relay authorizes fixture admission. Accounts clears the fixture.
	api.SetStagingSignupFixture(true, freshDID, func(context.Context, string) bool { return true })
	standingMember, err := store.GetMember(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	standingBefore, err := json.Marshal(standingMember)
	if err != nil {
		t.Fatal(err)
	}
	reset := func(targetDID, token string) int {
		request, _ := http.NewRequest(http.MethodPost, base+"/internal/staging/signup-fixture/"+targetDID+"/reset", strings.NewReader(`{"did":"`+targetDID+`"}`))
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		return response.StatusCode
	}
	for _, denied := range []struct{ did, token string }{
		{did, "current-admin"}, {freshDID, "wrong-admin"},
	} {
		if status := reset(denied.did, denied.token); status != http.StatusConflict {
			t.Fatalf("unauthorized fixture reset: %d", status)
		}
		if member, err := store.GetMember(t.Context(), freshDID); err != nil || member == nil || !member.EmailVerified {
			t.Fatal("refused reset changed the verified fixture")
		}
	}
	if status := reset(freshDID, "current-admin"); status != http.StatusOK {
		t.Fatalf("coordinated reset: %d", status)
	}
	if member, err := store.GetMember(t.Context(), freshDID); err != nil || member != nil {
		t.Fatal("reset retained fixture enrollment")
	}
	if response := verify(); response.Header.Get("Location") == "/" {
		t.Fatal("old verification link survived reset")
	}
	status, data = call("POST", "/api/v1/account/email", `{"email":"fresh-again@example.test","termsAccepted":true}`, freshProof)
	if status != http.StatusOK {
		t.Fatalf("signup after retained-state reset: %d %s", status, data)
	}
	queued, err = store.ClaimPendingNotifications(t.Context(), time.Now().Unix(), 100)
	if err != nil {
		t.Fatal(err)
	}
	verifyURL = ""
	for _, notification := range queued {
		if notification.Kind != relaystore.NotificationKindAccountsMessage {
			continue
		}
		message, err := store.AccountsMessage(notification)
		if err != nil || message.To != "fresh-again@example.test" {
			continue
		}
		for _, field := range strings.Fields(message.Text) {
			if strings.HasPrefix(field, "https://build.example/verify-email?") {
				verifyURL = field
			}
		}
	}
	parsed, err = url.Parse(verifyURL)
	if err != nil || parsed.Query().Get("token") == "" {
		t.Fatal("second signup did not queue a verification link")
	}
	if response := verify(); response.StatusCode != http.StatusSeeOther {
		t.Fatalf("second signup verification: %d", response.StatusCode)
	}
	if member, err := store.GetMember(t.Context(), freshDID); err != nil || member == nil || !member.EmailVerified || member.ContactEmail != "fresh-again@example.test" {
		t.Fatal("second signup did not persist verified contact")
	}
	standingMember, err = store.GetMember(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	standingAfter, err := json.Marshal(standingMember)
	if err != nil || !bytes.Equal(standingBefore, standingAfter) {
		t.Fatal("fixture reset changed the standing account")
	}
	// An existing public-site HMAC recovery cookie crosses the one-time
	// handoff without gaining enrollment purpose or a longer lifetime.
	legacyIssuer, err := sessions.NewIssuer(secret, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	recoveryProof, err := legacyIssuer.Issue(did, "owner.example", "owner.test", "integration-browser", sessions.FlowRecovery)
	if err != nil {
		t.Fatal(err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	nonceHash := sha256.Sum256([]byte(nonce))
	bridgeRequest, _ := http.NewRequest("GET", base+"/account/build-handoff?nh="+base64.RawURLEncoding.EncodeToString(nonceHash[:]), nil)
	bridgeRequest.Host = "site.example"
	bridgeRequest.Header.Set("User-Agent", "integration-browser")
	bridgeRequest.AddCookie(&http.Cookie{Name: "atmos_account_ticket", Value: recoveryProof})
	bridged, err := client.Do(bridgeRequest)
	if err != nil {
		t.Fatal(err)
	}
	bridged.Body.Close()
	target, err := url.Parse(bridged.Header.Get("Location"))
	if err != nil || bridged.StatusCode != 303 || target.Host != "build.example" || target.Query().Get("ticket") == "" {
		t.Fatalf("legacy recovery handoff failed: status=%d", bridged.StatusCode)
	}
	redeem := func() *http.Response {
		request, _ := http.NewRequest("GET", base+target.RequestURI(), nil)
		request.Host = "build.example"
		request.Header.Set("User-Agent", "integration-browser")
		request.AddCookie(&http.Cookie{Name: "build_login_nonce", Value: nonce})
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response
	}
	handoff := redeem()
	recoveryCookie := ""
	for _, cookie := range handoff.Cookies() {
		if cookie.Name == "atmos_account_session" && cookie.Value != "" {
			t.Fatal("recovery handoff issued enrollment cookie")
		}
		if cookie.Name == "atmos_account_ticket" {
			recoveryCookie = cookie.Value
			if cookie.MaxAge > 5*60 || cookie.Domain != "" {
				t.Fatal("recovery lifetime or host scope widened")
			}
		}
	}
	if recoveryCookie == "" {
		t.Fatalf("recovery cookie missing: status=%d", handoff.StatusCode)
	}
	if _, err := verifier.Verify(recoveryCookie, "integration-browser", sessions.FlowRecovery); err != nil {
		t.Fatalf("recovery purpose lost: %v", err)
	}
	for _, cookie := range redeem().Cookies() {
		if cookie.Name == "atmos_account_ticket" && cookie.Value != "" {
			t.Fatal("handoff replay issued another recovery cookie")
		}
	}

	relayServer.Close()
	if status, _ := call("GET", "/healthz", "", ""); status != 200 {
		t.Fatalf("liveness waits for Relay: %d", status)
	}
	if status, _ := call("GET", "/account/console", "", proof); status != 200 {
		t.Fatalf("static shell waits for Relay: %d", status)
	}
}
