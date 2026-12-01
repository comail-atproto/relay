// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

const accountsSendingDNSPath = "/internal/accounts/v1/domains/sending-dns"

type sendingTXTRecord struct {
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (a *API) serveAccountsSendingDNS(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DID    string `json:"did"`
		Domain string `json:"domain"`
	}
	if !decodeAccountsRequest(w, r, &in) || !did.Valid(in.DID) || !isValidDomain(in.Domain) {
		http.Error(w, "invalid domain request", http.StatusBadRequest)
		return
	}
	out := struct {
		Domain  string             `json:"domain"`
		Status  string             `json:"status"`
		Records []sendingTXTRecord `json:"records,omitempty"`
	}{Domain: strings.ToLower(in.Domain), Status: "pending"}
	md, err := a.store.GetOwnedMemberDomain(r.Context(), in.DID, out.Domain)
	if err != nil {
		http.Error(w, "sending DNS unavailable", http.StatusServiceUnavailable)
		return
	}
	if md == nil || len(md.DKIMRSAPriv) == 0 && len(md.DKIMEdPriv) == 0 {
		writeJSON(w, http.StatusOK, out)
		return
	}
	ip, err := netip.ParseAddr(a.consoleDomain.RelayPublicIP)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		http.Error(w, "sending DNS unavailable", http.StatusServiceUnavailable)
		return
	}
	keys, err := relay.DKIMKeysFromStored(strings.ToLower(md.DKIMSelector), md.DKIMRSAPriv, md.DKIMEdPriv)
	if err != nil || md.DKIMSelector == "" {
		http.Error(w, "sending DNS unavailable", http.StatusServiceUnavailable)
		return
	}
	out.Status = "available"
	out.Records = []sendingTXTRecord{
		{"spf", out.Domain, buildSPFValue(ip.String())},
		{"dkim", keys.RSASelectorName() + "._domainkey." + out.Domain, keys.RSADNSRecord()},
		{"dkim", keys.EdSelectorName() + "._domainkey." + out.Domain, keys.EdDNSRecord()},
		{"dmarc", "_dmarc." + out.Domain, buildDMARCValue(md.ContactEmail)},
	}
	writeJSON(w, http.StatusOK, out)
}
