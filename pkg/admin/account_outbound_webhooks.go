// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/webhooks"
)

// Outbound endpoint credentials and delivery payloads stay in Relay. The owner
// comes from the signed member proof checked by the scoped account API.
type outboundWebhookHandler struct {
	store    MemberWebhookStore
	did      string
	basePath string
}

func (a *API) serveOutboundWebhooks(w http.ResponseWriter, r *http.Request, did string) {
	owner := webhookRequestOwner(r)
	if owner == "" || owner != did {
		http.Error(w, "account proof required", http.StatusUnauthorized)
		return
	}
	ServeMemberWebhooks(w, r, a.store, did, "/admin/account/member/"+did+"/webhooks")
}

type MemberWebhookStore interface {
	CreateWebhookEndpoint(ctx context.Context, e *relaystore.WebhookEndpoint) (int64, error)
	ListWebhookEndpoints(ctx context.Context, did string) ([]*relaystore.WebhookEndpoint, error)
	GetWebhookEndpoint(ctx context.Context, id int64, did string) (*relaystore.WebhookEndpoint, error)
	UpdateWebhookEndpoint(ctx context.Context, e *relaystore.WebhookEndpoint) error
	RotateWebhookEndpointSecret(ctx context.Context, id int64, did string) (string, error)
	DeleteWebhookEndpoint(ctx context.Context, id int64, did string) error
	ListWebhookDeliveries(ctx context.Context, did string, endpointID int64, limit, offset int) ([]*relaystore.WebhookDelivery, error)
	GetWebhookDelivery(ctx context.Context, id, did string) (*relaystore.WebhookDelivery, error)
	ReplayWebhookDelivery(ctx context.Context, id, did string) (string, error)
}

type buildersWebhookOwnerContextKey struct{}

func webhookRequestOwner(r *http.Request) string {
	if verified, ok := buildersAccountSession(r); ok {
		return verified.DID
	}
	did, _ := r.Context().Value(buildersWebhookOwnerContextKey{}).(string)
	return did
}

// Preserve the existing key-authenticated webhook API without granting that
// credential the console's wider account-management access.
func (a *API) authorizeWebhookSenderKey(r *http.Request) bool {
	path, found := strings.CutPrefix(r.URL.Path, "/admin/account/member/")
	if !found {
		return false
	}
	did, _, found := strings.Cut(path, "/")
	route, _, allowed := matchBuildersRoute(r.Method, r.URL.Path)
	if !found || did == "" || !allowed || !route.senderKey {
		return false
	}
	key := r.Header.Get("X-Comail-Sender-Key")
	if key == "" || len(key) > 4096 {
		return false
	}
	member, domains, err := a.store.GetMemberWithDomains(r.Context(), did)
	if err != nil {
		return false
	}
	if member == nil {
		equalizeBcryptTiming(key)
		return false
	}
	_, matched, err := a.matchMemberAPIKey(r.Context(), did, domains, key)
	if err != nil || !matched {
		return false
	}
	ctx := context.WithValue(r.Context(), buildersWebhookOwnerContextKey{}, did)
	*r = *r.WithContext(ctx)
	return true
}

// ServeMemberWebhooks serves JSON operations for an already authenticated owner.
// Callers enforce browser CSRF or the private service credential before entry.
func ServeMemberWebhooks(w http.ResponseWriter, r *http.Request, store MemberWebhookStore, did, basePath string) {
	handler := outboundWebhookHandler{store: store, did: did, basePath: basePath}
	if r.URL.Path == basePath {
		handler.handleAPIWebhooks(w, r)
	} else {
		handler.handleAPIWebhooksDetail(w, r)
	}
}

// Limit list errors to 200 runes; delivery detail retains the full error.
const deliveryLastErrorMaxLen = 200

// WebhookDeliveriesResponse omits payloads and returns newest-first metadata.
// HasMore indicates a full page, without a separate count query.
type WebhookDeliveriesResponse struct {
	Deliveries []WebhookDeliveryDTO `json:"deliveries"`
	Limit      int                  `json:"limit"`
	Offset     int                  `json:"offset"`
	HasMore    bool                 `json:"hasMore"`
}

// WebhookEndpointDTO reveals the secret only on creation and rotation.
// List and detail responses omit it; a lost secret must be rotated.
type WebhookEndpointDTO struct {
	ID             int64  `json:"id"`
	URL            string `json:"url"`
	EventFilter    string `json:"eventFilter"`
	Active         bool   `json:"active"`
	Description    string `json:"description,omitempty"`
	CreatedAt      string `json:"createdAt"`
	UpdatedAt      string `json:"updatedAt"`
	LastFiredAt    string `json:"lastFiredAt,omitempty"`
	LastStatus     int    `json:"lastStatus,omitempty"`
	LastError      string `json:"lastError,omitempty"`
	DeliveredCount int64  `json:"deliveredCount"`
	FailedCount    int64  `json:"failedCount"`
	Secret         string `json:"secret,omitempty"`
}

// WebhookDeliveryDTO includes the payload only in delivery detail responses.
type WebhookDeliveryDTO struct {
	ID            string          `json:"id"`
	EndpointID    int64           `json:"endpointId"`
	EventType     string          `json:"eventType"`
	Status        string          `json:"status"` // pending | delivered | dead
	AttemptCount  int             `json:"attemptCount"`
	NextAttemptAt string          `json:"nextAttemptAt,omitempty"`
	LastStatus    int             `json:"lastStatus,omitempty"`
	LastError     string          `json:"lastError,omitempty"`
	CreatedAt     string          `json:"createdAt"`
	UpdatedAt     string          `json:"updatedAt"`
	SucceededAt   string          `json:"succeededAt,omitempty"`
	DeadAt        string          `json:"deadAt,omitempty"`
	Payload       json.RawMessage `json:"payload,omitempty"`
}

type WebhookEndpointsListResponse struct {
	Endpoints       []WebhookEndpointDTO `json:"endpoints"`
	SupportedEvents []string             `json:"supportedEvents"`
}

type CreateWebhookEndpointRequest struct {
	URL         string `json:"url"`
	EventFilter string `json:"eventFilter,omitempty"`
	Active      *bool  `json:"active,omitempty"`
	Description string `json:"description,omitempty"`
}

// UpdateWebhookEndpointRequest changes only supplied fields.
type UpdateWebhookEndpointRequest struct {
	URL         *string `json:"url,omitempty"`
	EventFilter *string `json:"eventFilter,omitempty"`
	Active      *bool   `json:"active,omitempty"`
	Description *string `json:"description,omitempty"`
}

func (h *outboundWebhookHandler) handleAPIWebhooks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.handleAPIWebhooksList(w, r)
	case http.MethodPost:
		h.handleAPIWebhooksCreate(w, r)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (h *outboundWebhookHandler) handleAPIWebhooksList(w http.ResponseWriter, r *http.Request) {
	store, did := h.store, h.did
	rows, err := store.ListWebhookEndpoints(r.Context(), did)
	if err != nil {
		log.Printf("api.webhooks.list: did=%s error=%v", loghash.ForLog(did), err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	out := make([]WebhookEndpointDTO, 0, len(rows))
	for _, e := range rows {
		out = append(out, endpointDTO(e, false /* include secret */))
	}
	writeJSON(w, http.StatusOK, WebhookEndpointsListResponse{
		Endpoints:       out,
		SupportedEvents: relaystore.AllWebhookEventTypes,
	})
}

func (h *outboundWebhookHandler) handleAPIWebhooksCreate(w http.ResponseWriter, r *http.Request) {
	store, did := h.store, h.did
	var req CreateWebhookEndpointRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	if req.URL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "url required"})
		return
	}
	if !strings.HasPrefix(req.URL, "https://") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "url must use https://"})
		return
	}
	if err := webhooks.ValidateEndpointURL(req.URL, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	filter := strings.TrimSpace(req.EventFilter)
	filter, err := relaystore.NormalizeEventFilter(filter)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	secret, err := relaystore.NewWebhookSecret()
	if err != nil {
		log.Printf("api.webhooks.create: did=%s secret_err=%v", loghash.ForLog(did), err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	active := relaystore.WebhookEndpointActive
	if req.Active != nil && !*req.Active {
		active = relaystore.WebhookEndpointDisabled
	}
	e := &relaystore.WebhookEndpoint{
		MemberDID:   did,
		URL:         req.URL,
		Secret:      secret,
		EventFilter: filter,
		Active:      active,
		Description: strings.TrimSpace(req.Description),
	}
	if _, err := store.CreateWebhookEndpoint(r.Context(), e); err != nil {
		if errors.Is(err, relaystore.ErrTooManyWebhookEndpoints) {
			log.Printf("api.webhooks.create.cap: did=%s cap=%d", loghash.ForLog(did), relaystore.MaxWebhookEndpointsPerMember)
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error": "webhook endpoint cap reached",
				"limit": relaystore.MaxWebhookEndpointsPerMember,
			})
			return
		}
		log.Printf("api.webhooks.create: did=%s error=%v", loghash.ForLog(did), err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	log.Printf("api.webhooks.create: did=%s id=%d url_host=%s filter=%s", loghash.ForLog(did), e.ID, loghash.RedactURL(e.URL), e.EventFilter)
	writeJSON(w, http.StatusCreated, endpointDTO(e, true))
}

func (h *outboundWebhookHandler) handleAPIWebhooksDetail(w http.ResponseWriter, r *http.Request) {
	prefix := h.basePath + "/"
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	if rest == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	parts := strings.Split(rest, "/")

	if parts[0] == "deliveries" {
		if len(parts) == 2 {
			h.handleAPIWebhookDeliveryDetail(w, r, parts[1])
			return
		}
		if len(parts) == 3 && parts[2] == "replay" {
			h.handleAPIWebhookDeliveryReplay(w, r, parts[1])
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}

	endpointID, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || endpointID <= 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	switch {
	case len(parts) == 1:
		h.handleAPIWebhookEndpointMethods(w, r, endpointID)
	case len(parts) == 2 && parts[1] == "rotate-secret":
		h.handleAPIWebhookRotateSecret(w, r, endpointID)
	case len(parts) == 2 && parts[1] == "deliveries":
		h.handleAPIWebhookDeliveriesList(w, r, endpointID)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func (h *outboundWebhookHandler) handleAPIWebhookEndpointMethods(w http.ResponseWriter, r *http.Request, id int64) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.handleAPIWebhookGet(w, r, id)
	case http.MethodPatch:
		h.handleAPIWebhookUpdate(w, r, id)
	case http.MethodDelete:
		h.handleAPIWebhookDelete(w, r, id)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (h *outboundWebhookHandler) handleAPIWebhookGet(w http.ResponseWriter, r *http.Request, id int64) {
	store, did := h.store, h.did
	e, err := store.GetWebhookEndpoint(r.Context(), id, did)
	if errors.Is(err, relaystore.ErrWebhookEndpointNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		log.Printf("api.webhooks.get: did=%s id=%d error=%v", loghash.ForLog(did), id, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, endpointDTO(e, false))
}

func (h *outboundWebhookHandler) handleAPIWebhookUpdate(w http.ResponseWriter, r *http.Request, id int64) {
	store, did := h.store, h.did
	var req UpdateWebhookEndpointRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	existing, err := store.GetWebhookEndpoint(r.Context(), id, did)
	if errors.Is(err, relaystore.ErrWebhookEndpointNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		log.Printf("api.webhooks.update.lookup: did=%s id=%d error=%v", loghash.ForLog(did), id, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if req.URL != nil {
		u := strings.TrimSpace(*req.URL)
		if u == "" || !strings.HasPrefix(u, "https://") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "url must be https://"})
			return
		}
		if err := webhooks.ValidateEndpointURL(u, false); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		existing.URL = u
	}
	if req.EventFilter != nil {
		filter, err := relaystore.NormalizeEventFilter(*req.EventFilter)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		existing.EventFilter = filter
	}
	if req.Active != nil {
		if *req.Active {
			existing.Active = relaystore.WebhookEndpointActive
		} else {
			existing.Active = relaystore.WebhookEndpointDisabled
		}
	}
	if req.Description != nil {
		existing.Description = strings.TrimSpace(*req.Description)
	}
	if err := store.UpdateWebhookEndpoint(r.Context(), existing); err != nil {
		log.Printf("api.webhooks.update: did=%s id=%d error=%v", loghash.ForLog(did), id, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, endpointDTO(existing, false))
}

func (h *outboundWebhookHandler) handleAPIWebhookDelete(w http.ResponseWriter, r *http.Request, id int64) {
	store, did := h.store, h.did
	if err := store.DeleteWebhookEndpoint(r.Context(), id, did); err != nil {
		if errors.Is(err, relaystore.ErrWebhookEndpointNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		log.Printf("api.webhooks.delete: did=%s id=%d error=%v", loghash.ForLog(did), id, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	log.Printf("api.webhooks.delete: did=%s id=%d", loghash.ForLog(did), id)
	w.WriteHeader(http.StatusNoContent)
}

func (h *outboundWebhookHandler) handleAPIWebhookRotateSecret(w http.ResponseWriter, r *http.Request, id int64) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	store, did := h.store, h.did
	secret, err := store.RotateWebhookEndpointSecret(r.Context(), id, did)
	if errors.Is(err, relaystore.ErrWebhookEndpointNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		log.Printf("api.webhooks.rotate: did=%s id=%d error=%v", loghash.ForLog(did), id, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	log.Printf("api.webhooks.rotate: did=%s id=%d", loghash.ForLog(did), id)
	// If refetch fails, still return the new secret so the caller can save it.
	updated, err := store.GetWebhookEndpoint(r.Context(), id, did)
	if err != nil {
		log.Printf("api.webhooks.rotate.refetch: did=%s id=%d error=%v", loghash.ForLog(did), id, err)
		writeJSON(w, http.StatusOK, map[string]string{"secret": secret})
		return
	}
	updated.Secret = secret
	writeJSON(w, http.StatusOK, endpointDTO(updated, true))
}

func (h *outboundWebhookHandler) handleAPIWebhookDeliveriesList(w http.ResponseWriter, r *http.Request, endpointID int64) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	store, did := h.store, h.did
	// Return 404 for a missing or foreign endpoint rather than an empty list.
	if _, err := store.GetWebhookEndpoint(r.Context(), endpointID, did); err != nil {
		if errors.Is(err, relaystore.ErrWebhookEndpointNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		log.Printf("api.webhooks.deliveries.lookup: did=%s id=%d error=%v", loghash.ForLog(did), endpointID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := store.ListWebhookDeliveries(r.Context(), did, endpointID, limit, offset)
	if err != nil {
		log.Printf("api.webhooks.deliveries.list: did=%s id=%d error=%v", loghash.ForLog(did), endpointID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	out := make([]WebhookDeliveryDTO, 0, len(rows))
	for _, d := range rows {
		out = append(out, deliveryDTOList(d))
	}
	writeJSON(w, http.StatusOK, WebhookDeliveriesResponse{
		Deliveries: out,
		Limit:      limit,
		Offset:     offset,
		HasMore:    len(rows) == limit,
	})
}

func (h *outboundWebhookHandler) handleAPIWebhookDeliveryDetail(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	store, did := h.store, h.did
	d, err := store.GetWebhookDelivery(r.Context(), id, did)
	if errors.Is(err, relaystore.ErrWebhookDeliveryNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		log.Printf("api.webhooks.delivery.get: did=%s id=%s error=%v", loghash.ForLog(did), id, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, deliveryDTO(d, true))
}

func (h *outboundWebhookHandler) handleAPIWebhookDeliveryReplay(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	store, did := h.store, h.did
	newID, err := store.ReplayWebhookDelivery(r.Context(), id, did)
	if err != nil {
		if errors.Is(err, relaystore.ErrWebhookDeliveryNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		log.Printf("api.webhooks.replay: did=%s id=%s error=%v", loghash.ForLog(did), id, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	log.Printf("api.webhooks.replay: did=%s original=%s new=%s", loghash.ForLog(did), id, newID)
	writeJSON(w, http.StatusAccepted, map[string]string{
		"originalDeliveryId": id,
		"deliveryId":         newID,
	})
}

// endpointDTO includes the secret only when explicitly requested for creation
// or rotation; routine reads must not reveal credentials.
func endpointDTO(e *relaystore.WebhookEndpoint, includeSecret bool) WebhookEndpointDTO {
	d := WebhookEndpointDTO{
		ID:             e.ID,
		URL:            e.URL,
		EventFilter:    e.EventFilter,
		Active:         e.Active == relaystore.WebhookEndpointActive,
		Description:    e.Description,
		CreatedAt:      e.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:      e.UpdatedAt.UTC().Format(time.RFC3339),
		LastStatus:     e.LastStatus,
		LastError:      e.LastError,
		DeliveredCount: e.DeliveredCount,
		FailedCount:    e.FailedCount,
	}
	if !e.LastFiredAt.IsZero() {
		d.LastFiredAt = e.LastFiredAt.UTC().Format(time.RFC3339)
	}
	if includeSecret {
		d.Secret = e.Secret
	}
	return d
}

// deliveryDTOList omits the payload and truncates the error for list responses.
func deliveryDTOList(d *relaystore.WebhookDelivery) WebhookDeliveryDTO {
	out := deliveryDTO(d, false)
	out.LastError = truncateError(out.LastError)
	return out
}

// truncateError caps the output at 200 runes, including the ellipsis.
// Rune-based slicing preserves multibyte characters.
func truncateError(err string) string {
	r := []rune(err)
	if len(r) <= deliveryLastErrorMaxLen {
		return err
	}
	return string(r[:deliveryLastErrorMaxLen-1]) + "…"
}

func deliveryDTO(d *relaystore.WebhookDelivery, includePayload bool) WebhookDeliveryDTO {
	out := WebhookDeliveryDTO{
		ID:           d.ID,
		EndpointID:   d.EndpointID,
		EventType:    d.EventType,
		Status:       d.Status(),
		AttemptCount: d.AttemptCount,
		LastStatus:   d.LastStatus,
		LastError:    d.LastError,
		CreatedAt:    d.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:    d.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if !d.NextAttemptAt.IsZero() {
		out.NextAttemptAt = d.NextAttemptAt.UTC().Format(time.RFC3339)
	}
	if d.SucceededAt.Valid {
		out.SucceededAt = d.SucceededAt.Time.UTC().Format(time.RFC3339)
	}
	if d.DeadAt.Valid {
		out.DeadAt = d.DeadAt.Time.UTC().Format(time.RFC3339)
	}
	if includePayload && len(d.Payload) > 0 {
		out.Payload = json.RawMessage(d.Payload)
	}
	return out
}
