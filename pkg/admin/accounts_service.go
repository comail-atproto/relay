// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// AccountsServiceToken is separate from browser-bound API and admin credentials.
func AccountsServiceToken(adminToken string) string {
	return accountsToken(adminToken, "comail-accounts-service-v1")
}

func accountsToken(adminToken, scope string) string {
	if adminToken == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(adminToken))
	_, _ = mac.Write([]byte(scope))
	return hex.EncodeToString(mac.Sum(nil))
}

func decodeAccountsRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if err != nil {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return false
		}
		seen[name] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil && decoder.Decode(new(any)) == io.EOF
}
func (a *API) serveAccountsService(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	provided, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	scope := "comail-accounts-service-v1"
	if r.URL.Path == accountsSendingDNSPath {
		scope = "comail-accounts-sending-dns-v1"
	}
	expected, previous := accountsToken(a.adminToken, scope), accountsToken(a.prevAdminToken, scope)
	primaryOK := subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
	previousOK := subtle.ConstantTimeCompare([]byte(provided), []byte(previous)) == 1
	if !ok || provided == "" || !(expected != "" && primaryOK || previous != "" && previousOK) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case accountsSendingDNSPath:
		a.serveAccountsSendingDNS(w, r)
	case "/internal/accounts/v1/domains/provision":
		a.provisionAccountDomain(w, r)
	case "/internal/accounts/v1/effects":
		a.applyAccountEffect(w, r)
	case "/internal/accounts/v1/messages":
		var m relaystore.AccountsMessage
		if !decodeAccountsRequest(w, r, &m) {
			http.Error(w, "invalid message", http.StatusBadRequest)
			return
		}
		if err := a.store.QueueAccountsMessage(r.Context(), m); err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, relaystore.ErrAccountsContactConflict) {
				status = http.StatusConflict
			}
			if errors.Is(err, relaystore.ErrAccountsMailRateLimited) {
				status = http.StatusTooManyRequests
			}
			http.Error(w, "message queue unavailable", status)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"accepted": true})
	default:
		if path, ok := strings.CutPrefix(r.URL.Path, "/internal/accounts/v1/members/"); ok {
			if did, ok := strings.CutSuffix(path, "/cleanup"); ok && !strings.Contains(did, "/") {
				a.cleanupAccountMail(w, r, did)
				return
			}
		}
		http.NotFound(w, r)
	}
}
