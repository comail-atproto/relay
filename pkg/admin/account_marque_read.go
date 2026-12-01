// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"encoding/json"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"log"
	"net/http"
	"strings"
	"time"
)

// MarquePurchaseLister reads domains registered on a user's PDS.
type MarquePurchaseLister interface {
	ListUserDomains(ctx context.Context, did, pdsHost string) ([]string, error)
}

type MemberMarqueReader struct {
	Store interface {
		ListMemberDomains(context.Context, string) ([]relaystore.MemberDomain, error)
	}
	PurchaseLister MarquePurchaseLister
	Detector       interface {
		Detect(context.Context, string, string, string) (bool, error)
	}
}

type MarquePurchase struct {
	Domain string `json:"domain"`
}
type MarquePurchasesResponse struct {
	Purchases []MarquePurchase `json:"purchases"`
}
type MarqueProbeRequest struct {
	Domain string `json:"domain"`
}
type MarqueProbeResponse struct {
	Detected            bool `json:"detected"`
	HandleMatchesDomain bool `json:"handleMatchesDomain"`
}

func (a *API) serveMarquePurchases(w http.ResponseWriter, r *http.Request, did string) {
	(MemberMarqueReader{Store: a.store, PurchaseLister: a.consoleDomain.MarquePurchaseLister}).ServePurchases(w, r, did)
}
func (a *API) serveMarqueProbe(w http.ResponseWriter, r *http.Request, did string) {
	verified, ok := buildersAccountSession(r)
	if !ok || verified.DID != did {
		http.Error(w, "account proof required", http.StatusUnauthorized)
		return
	}
	(MemberMarqueReader{Detector: a.consoleDomain.MarqueDetector}).ServeProbe(w, r, did, verified.Handle)
}

// Give the optional PDS lookup a three-second context deadline.
const marquePurchasesTimeout = 3 * time.Second

// handleAPIMarquePurchases accepts GET and HEAD with an account session.
// It normalizes and deduplicates PDS domains, then excludes enrolled domains
// when the store lookup succeeds. Empty results serialize as an array.
func (h MemberMarqueReader) ServePurchases(w http.ResponseWriter, r *http.Request, did string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if h.PurchaseLister == nil {
		writeJSON(w, http.StatusOK, MarquePurchasesResponse{Purchases: []MarquePurchase{}})
		return
	}

	// An empty PDS host asks the Marque client to resolve it from the DID.
	lctx, lcancel := context.WithTimeout(r.Context(), marquePurchasesTimeout)
	records, err := h.PurchaseLister.ListUserDomains(lctx, did, "")
	lcancel()
	if err != nil {
		log.Printf("api.marque_purchases: did=%s list_error=%v (degrading to empty)", loghash.ForLog(did), err)
		writeJSON(w, http.StatusOK, MarquePurchasesResponse{Purchases: []MarquePurchase{}})
		return
	}

	// If the store lookup fails, keep the PDS list; enrollment still
	// checks duplicates when the selected domain is submitted.
	enrolled := map[string]struct{}{}
	domains, err := h.Store.ListMemberDomains(r.Context(), did)
	if err != nil {
		log.Printf("api.marque_purchases: did=%s list_domains_error=%v (no enrolled filter)", loghash.ForLog(did), err)
	} else {
		for _, d := range domains {
			enrolled[strings.ToLower(strings.TrimSpace(d.Domain))] = struct{}{}
		}
	}

	out := make([]MarquePurchase, 0, len(records))
	seen := map[string]struct{}{}
	for _, rec := range records {
		dom := strings.ToLower(strings.TrimSpace(rec))
		if dom == "" {
			continue
		}
		if _, ok := enrolled[dom]; ok {
			continue
		}
		if _, ok := seen[dom]; ok {
			continue
		}
		seen[dom] = struct{}{}
		out = append(out, MarquePurchase{Domain: dom})
	}

	writeJSON(w, http.StatusOK, MarquePurchasesResponse{Purchases: out})
}

// handleAPIMarqueProbe checks a candidate domain before enrollment. A missing
// detector returns 503; probe errors log and the detection result passes through.
func (h MemberMarqueReader) ServeProbe(w http.ResponseWriter, r *http.Request, did, handle string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var rawDomain string
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "application/json") {
		var req MarqueProbeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		rawDomain = req.Domain
	} else {
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid form"})
			return
		}
		rawDomain = r.PostFormValue("domain")
	}
	domain := strings.ToLower(strings.TrimSpace(rawDomain))
	if !isValidDomain(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid domain"})
		return
	}

	if h.Detector == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "marque detector unavailable"})
		return
	}

	mctx, mcancel := context.WithTimeout(r.Context(), 3*time.Second)
	detected, err := h.Detector.Detect(mctx, did, "", domain)
	mcancel()
	if err != nil {
		log.Printf("api.marque_probe: did=%s domain=%s detect_error=%v", loghash.ForLog(did), domain, err)
	}

	writeJSON(w, http.StatusOK, MarqueProbeResponse{
		Detected:            detected,
		HandleMatchesDomain: handle != "" && strings.EqualFold(handle, domain),
	})
}
