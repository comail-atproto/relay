// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// handleDKIMCheck is a diagnostic endpoint that pulls a domain's stored
// DKIM private keys, derives the public keys, queries DNS for the
// published TXT records, and reports whether they match. Used to
// diagnose dkim=fail at receivers without direct DB access.
//
// GET /admin/dkim-check/{domain}
func (a *API) handleDKIMCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	domain := strings.TrimPrefix(r.URL.Path, "/admin/dkim-check/")
	if domain == "" {
		http.Error(w, "usage: GET /admin/dkim-check/{domain}", http.StatusBadRequest)
		return
	}

	md, err := a.store.GetMemberDomain(r.Context(), domain)
	if err != nil {
		log.Printf("admin.dkim-check: domain=%s store_err=%v", domain, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if md == nil {
		http.Error(w, "domain not found", http.StatusNotFound)
		return
	}

	result := struct {
		Domain   string `json:"domain"`
		Selector string `json:"selector"`
		RSA      struct {
			DNSName     string `json:"dns_name"`
			StoredPub   string `json:"stored_pub"`
			DNSPub      string `json:"dns_pub"`
			Match       bool   `json:"match"`
			DNSError    string `json:"dns_error,omitempty"`
			KeyParseErr string `json:"key_parse_error,omitempty"`
		} `json:"rsa"`
		Ed struct {
			DNSName     string `json:"dns_name"`
			StoredPub   string `json:"stored_pub"`
			DNSPub      string `json:"dns_pub"`
			Match       bool   `json:"match"`
			DNSError    string `json:"dns_error,omitempty"`
			KeyParseErr string `json:"key_parse_error,omitempty"`
		} `json:"ed"`
		Healthy bool `json:"healthy"`
	}{
		Domain:   domain,
		Selector: md.DKIMSelector,
	}

	keys, err := relay.DKIMKeysFromStored(md.DKIMSelector, md.DKIMRSAPriv, md.DKIMEdPriv)
	if err != nil {
		result.RSA.KeyParseErr = err.Error()
		result.Ed.KeyParseErr = err.Error()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
		return
	}

	rsaSelector := keys.RSASelectorName()
	edSelector := keys.EdSelectorName()

	result.RSA.DNSName = fmt.Sprintf("%s._domainkey.%s", rsaSelector, domain)
	result.Ed.DNSName = fmt.Sprintf("%s._domainkey.%s", edSelector, domain)

	storedRSARecord := keys.RSADNSRecord()
	storedEdRecord := keys.EdDNSRecord()
	result.RSA.StoredPub = storedRSARecord
	result.Ed.StoredPub = storedEdRecord

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	rsaTXTs, err := net.DefaultResolver.LookupTXT(ctx, result.RSA.DNSName)
	if err != nil {
		result.RSA.DNSError = err.Error()
	} else {
		dnsRSA := strings.Join(rsaTXTs, "\n")
		result.RSA.DNSPub = dnsRSA
		result.RSA.Match = dns.DKIMRecordsMatch(rsaTXTs, storedRSARecord)
	}

	edTXTs, err := net.DefaultResolver.LookupTXT(ctx, result.Ed.DNSName)
	if err != nil {
		result.Ed.DNSError = err.Error()
	} else {
		dnsEd := strings.Join(edTXTs, "\n")
		result.Ed.DNSPub = dnsEd
		result.Ed.Match = dns.DKIMRecordsMatch(edTXTs, storedEdRecord)
	}

	result.Healthy = result.RSA.Match && result.Ed.Match

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}
