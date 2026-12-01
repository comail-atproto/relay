// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/gdpr"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/notify"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// SetOpMailer configures system-mail delivery, the operator recipient and the
// private review URL. Operator pings need a fallback or signup recipient; a nil
// mailer disables direct sends and makes queued delivery return an error.
func (a *API) SetOpMailer(mailer *relay.OpMailer, operatorForwardTo, reviewBaseURL string) {
	a.opMailer = mailer
	a.operatorForwardTo = operatorForwardTo
	a.opMailReviewBaseURL = strings.TrimRight(reviewBaseURL, "/")
	a.opMailRelayDomain = a.domain
}

// SetOperatorMailRecipients configures signup and complaint recipients at startup.
func (a *API) SetOperatorMailRecipients(recipients relay.OperatorMailRecipients) {
	a.operatorMailRecipients = recipients
}

func (a *API) SetOpMailPublicSite(origin string) {
	if origin != "" {
		a.opMailPublicSite = origin
	}
}

// escapeDIDForPath also escapes colons, which url.PathEscape leaves intact,
// so email clients preserve the DID in review links.
func escapeDIDForPath(did string) string {
	return strings.ReplaceAll(url.PathEscape(did), ":", "%3A")
}

// SetNotifier enables optional asynchronous state-change webhooks.
func (a *API) SetNotifier(n *notify.Sender) {
	a.notifier = n
}

// SetAlertNtfy configures the alert topic and credential for manual test pages.
func (a *API) SetAlertNtfy(topicURL, token string) {
	a.alertNtfyTopicURL = strings.TrimRight(topicURL, "/")
	a.alertNtfyToken = token
}

func (a *API) TestPageEnabled() bool {
	return a.alertNtfyTopicURL != "" && a.alertNtfyToken != ""
}

// FireTestPage sends a high-priority alert synchronously and returns the result
// for the dashboard. Missing configuration returns an error.
func (a *API) FireTestPage(ctx context.Context) (string, error) {
	if a.alertNtfyTopicURL == "" || a.alertNtfyToken == "" {
		return "", fmt.Errorf("test page not configured (alertNtfyTopicURL / NTFY_ATMOS_TOKEN unset)")
	}
	when := time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	body := fmt.Sprintf("This is a manual test page from the comail operator dashboard.\n\nIf you're reading this on your device, the high-severity alert path is working.\n\nFired: %s", when)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.alertNtfyTopicURL, strings.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("build test-page request: %w", err)
	}
	req.SetBasicAuth("comail-deploy-bot", a.alertNtfyToken)
	req.Header.Set("Title", "🔔 comail · test page")
	req.Header.Set("Priority", "high")
	req.Header.Set("Tags", "test_tube,comail")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("ntfy.testpage.error: post=%v", err)
		return "", fmt.Errorf("post to ntfy: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		log.Printf("ntfy.testpage.error: status=%d", resp.StatusCode)
		return "", fmt.Errorf("ntfy returned %d", resp.StatusCode)
	}
	log.Printf("ntfy.testpage.ok: topic=%s", a.alertNtfyTopicURL)
	return fmt.Sprintf("Test page sent to %s (priority high) at %s. Check your device.", a.alertNtfyTopicURL, when), nil
}

// NotifyStateChange accepts string event kinds for the UI callback.
func (a *API) NotifyStateChange(kind, did, reason string) {
	a.notifyEvent(notify.EventKind(kind), did, "", reason, "")
}

// notifyEvent submits an optional asynchronous webhook with the private review URL.
func (a *API) notifyEvent(kind notify.EventKind, did, domain, reason, contactEmail string) {
	if a.notifier == nil {
		return
	}
	a.notifier.Fire(notify.Event{
		Kind:         kind,
		MemberDID:    did,
		MemberDomain: domain,
		AdminURL:     a.opMailReviewBaseURL + "/ui/member/" + escapeDIDForPath(did),
		Reason:       reason,
		ContactEmail: contactEmail,
	})
}

// FireMemberWelcome queues welcome mail after approval. The worker handles
// retries/dead-lettering; absent contacts and enqueue failures are logged
// without failing approval.
func (a *API) FireMemberWelcome(ctx context.Context, domain, contactEmail string) {
	if contactEmail == "" {
		log.Printf("opmail.welcome.skipped: domain=%s reason=no_contact_email", domain)
		return
	}
	if _, err := a.store.EnqueueNotification(ctx, relaystore.NotificationKindWelcome, contactEmail, map[string]any{
		"domain": domain,
	}); err != nil {
		log.Printf("opmail.welcome.enqueue_error: domain=%s error=%v", domain, err)
	}
}

// FireFBLComplaint queues feedback-loop complaints only for the operator recipient.
func (a *API) FireFBLComplaint(ctx context.Context, memberDID, senderDomain, recipientDomain, feedbackType, provider string) {
	recipient := a.operatorMailRecipients.Recipient("fbl", a.operatorForwardTo)
	if recipient == "" {
		log.Printf("opmail.fbl_complaint.skipped: did=%s reason=no_operator_forward", loghash.ForLog(memberDID))
		return
	}
	if _, err := a.store.EnqueueNotification(ctx, relaystore.NotificationKindFBLComplaint, recipient, map[string]any{
		"memberDID":       memberDID,
		"senderDomain":    senderDomain,
		"recipientDomain": recipientDomain,
		"feedbackType":    feedbackType,
		"provider":        provider,
	}); err != nil {
		log.Printf("opmail.fbl_complaint.enqueue_error: did=%s error=%v", loghash.ForLog(memberDID), err)
	}
}

// DeadLetterNotification uses RFC3339 timestamps for operator clients.
type DeadLetterNotification struct {
	ID            int64          `json:"id"`
	Kind          string         `json:"kind"`
	Recipient     string         `json:"recipient"`
	Payload       map[string]any `json:"payload,omitempty"`
	Attempts      int            `json:"attempts"`
	LastError     string         `json:"lastError,omitempty"`
	CreatedAt     string         `json:"createdAt"`
	LastAttemptAt string         `json:"lastAttemptAt"`
	// Link targets the dashboard panel; empty when the review base URL is unset.
	Link string `json:"link,omitempty"`
}

// deadLetterPanelPath targets the dashboard rather than the purge action.
// opmail_deeplink_test.go checks it against the route inventory.
const deadLetterPanelPath = "/ui/#dashboard-stats"

// DeadLetterResponse preserves the envelope expected by operator clients.
type DeadLetterResponse struct {
	Notifications []DeadLetterNotification `json:"notifications"`
	Count         int                      `json:"count"`
}

// handleNotificationsDeadLetter requires admin authentication. GET lists
// exhausted deliveries, DELETE purges a dead-letter row, and POST returns one
// to the live queue with a fresh attempt budget after its delivery fault is fixed.
func (a *API) handleNotificationsDeadLetter(w http.ResponseWriter, r *http.Request) {
	if !a.requireAuth(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.handleDeadLetterList(w, r)
	case http.MethodDelete:
		a.handleDeadLetterPurge(w, r)
	case http.MethodPost:
		a.handleDeadLetterRedrive(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleDeadLetterRedrive returns 400 for invalid IDs and 404 for missing or
// live rows. Success returns 204 and restores the worker's retry budget.
func (a *API) handleDeadLetterRedrive(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.URL.Query().Get("id"))
	if raw == "" {
		http.Error(w, "id query parameter required", http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "id must be a positive integer", http.StatusBadRequest)
		return
	}
	redriven, err := a.store.RedriveDeadLetterNotification(r.Context(), id)
	if err != nil {
		log.Printf("admin.notifications.dead_letter.redrive.error: id=%d %v", id, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !redriven {
		http.Error(w, "no dead-letter notification with that id", http.StatusNotFound)
		return
	}
	log.Printf("admin.notifications.dead_letter.redriven: id=%d", id)
	w.WriteHeader(http.StatusNoContent)
}

// handleDeadLetterPurge removes only dead-letter rows, preserving live retries.
// Invalid IDs return 400; missing or live rows return 404.
func (a *API) handleDeadLetterPurge(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.URL.Query().Get("id"))
	if raw == "" {
		http.Error(w, "id query parameter required", http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "id must be a positive integer", http.StatusBadRequest)
		return
	}
	deleted, err := a.store.DeleteDeadLetterNotification(r.Context(), id)
	if err != nil {
		log.Printf("admin.notifications.dead_letter.purge.error: id=%d %v", id, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no dead-letter notification with that id", http.StatusNotFound)
		return
	}
	log.Printf("admin.notifications.dead_letter.purged: id=%d", id)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleDeadLetterList(w http.ResponseWriter, r *http.Request) {
	rows, err := a.store.ListDeadLetterNotifications(r.Context())
	if err != nil {
		log.Printf("admin.notifications.dead_letter.error: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	deadLetterLink := ""
	if a.opMailReviewBaseURL != "" {
		deadLetterLink = a.opMailReviewBaseURL + deadLetterPanelPath
	}

	resp := DeadLetterResponse{
		Notifications: make([]DeadLetterNotification, 0, len(rows)),
		Count:         len(rows),
	}
	for _, n := range rows {
		resp.Notifications = append(resp.Notifications, DeadLetterNotification{
			ID:            n.ID,
			Kind:          n.Kind,
			Recipient:     n.Recipient,
			Payload:       n.Payload,
			Attempts:      n.Attempts,
			LastError:     n.LastError,
			CreatedAt:     n.CreatedAt.Format(time.RFC3339),
			LastAttemptAt: n.NextAttemptAt.Format(time.RFC3339),
			Link:          deadLetterLink,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// DeliverNotification selects the mail template for a durable queue row.
// Success lets the worker delete it; errors trigger retry/dead-lettering.
// Unknown kinds and missing mail configuration must return errors rather
// than silently discard queued mail.
func (a *API) DeliverNotification(ctx context.Context, n relaystore.Notification) error {
	// Acknowledge queued welcomes from previous releases without sending them.
	if n.Kind == relaystore.NotificationKindNewsletterWelcome {
		return nil
	}
	if a.opMailer == nil {
		return fmt.Errorf("opmail disabled: no mailer configured")
	}
	if a.opMailRelayDomain == "" {
		return fmt.Errorf("opmail disabled: relay domain not configured")
	}
	opmailCtx := relay.OpMailContext{RelayDomain: a.opMailRelayDomain}
	domain, _ := n.Payload["domain"].(string)

	switch n.Kind {
	case relaystore.NotificationKindAccountNotice:
		return a.deliverAccountNotice(ctx, opmailCtx, n)
	case relaystore.NotificationKindAccountsMessage:
		message, err := a.store.AccountsMessage(n)
		if errors.Is(err, relaystore.ErrAccountsContactConflict) {
			return nil
		}
		if err != nil {
			return err
		}
		_, err = a.opMailer.SendServiceMessage(opmailCtx, message.To, message.Subject, message.Text)
		return err

	case relaystore.NotificationKindWelcome:
		_, err := a.opMailer.SendMemberWelcome(opmailCtx, n.Recipient, relay.MemberWelcomeData{Domain: domain})
		return err
	case relaystore.NotificationKindKeyRegenerated:
		_, err := a.opMailer.SendKeyRegenerated(opmailCtx, n.Recipient, relay.KeyRegeneratedData{Domain: domain})
		return err
	case relaystore.NotificationKindFBLComplaint:
		memberDID, _ := n.Payload["memberDID"].(string)
		senderDomain, _ := n.Payload["senderDomain"].(string)
		recipientDomain, _ := n.Payload["recipientDomain"].(string)
		feedbackType, _ := n.Payload["feedbackType"].(string)
		provider, _ := n.Payload["provider"].(string)
		_, err := a.opMailer.SendFBLComplaint(opmailCtx, n.Recipient, relay.FBLComplaintData{
			MemberDID:       memberDID,
			SenderDomain:    senderDomain,
			RecipientDomain: recipientDomain,
			FeedbackType:    feedbackType,
			Provider:        provider,
		})
		return err
	case relaystore.NotificationKindEmailVerification:
		verifyURL, _ := n.Payload["verifyURL"].(string)
		_, err := a.opMailer.SendEmailVerification(opmailCtx, n.Recipient, relay.EmailVerificationData{
			Domain:    domain,
			VerifyURL: verifyURL,
		})
		return err
	case relaystore.NotificationKindSignupVerification:
		// Signup verification uses a domain-free template.
		verifyURL, _ := n.Payload["verifyURL"].(string)
		_, err := a.opMailer.SendSignupVerification(opmailCtx, n.Recipient, relay.SignupVerificationData{
			VerifyURL: verifyURL,
		})
		return err
	default:
		return fmt.Errorf("unknown notification kind: %s", n.Kind)
	}
}

func (a *API) deliverAccountNotice(ctx context.Context, mailCtx relay.OpMailContext, n relaystore.Notification) error {
	e, current, err := a.store.AccountNoticeForDelivery(ctx, n)
	if err != nil || !current {
		return err
	}
	notice := e.Notice
	to := notice.ContactEmail
	urls := gdpr.URLBuilder{PublicBase: a.accountsOrigin}
	switch e.Kind {
	case relaystore.AccountEffectDeletionReminder:
		_, err = a.opMailer.SendDeletionReminder(mailCtx, to, relay.DeletionReminderData{
			Handle: notice.Handle, DeletionDate: gdpr.FormatDeletionDate(notice.CooldownEndsAt),
			ReactivateURL: urls.Reactivate(), ExportURL: urls.ExportDuringCooldown(),
		})
	case relaystore.AccountEffectDeletionCompleted:
		urls.PublicBase = a.opMailPublicSite
		_, err = a.opMailer.SendDeletionExecuted(mailCtx, to, relay.DeletionExecutedData{
			Handle: notice.Handle, RetentionURL: urls.Retention(),
		})
	case relaystore.AccountEffectDomainEnrolled:
		to = a.operatorMailRecipients.Recipient("signups", a.operatorForwardTo)
		if to == "" {
			return nil
		}
		_, err = a.opMailer.SendOperatorPing(mailCtx, to, relay.OperatorPingData{
			DID: e.DID, Domain: e.Domain, ContactEmail: notice.ContactEmail,
			ReviewURL: a.opMailReviewBaseURL + "/ui/member/" + escapeDIDForPath(e.DID),
		})
	case relaystore.AccountEffectEmailVerification:
		verifyURL, err := a.accountVerificationURL(url.Values{"token": {notice.VerificationToken}})
		if err != nil {
			return err
		}
		_, err = a.opMailer.SendEmailVerification(mailCtx, to, relay.EmailVerificationData{Domain: e.Domain, VerifyURL: verifyURL})
		return err
	case relaystore.AccountEffectKeyRotated:
		_, err = a.opMailer.SendKeyRegenerated(mailCtx, to, relay.KeyRegeneratedData{Domain: e.Domain})
	case relaystore.AccountEffectMemberWelcome:
		_, err = a.opMailer.SendMemberWelcome(mailCtx, to, relay.MemberWelcomeData{Domain: e.Domain})
	}
	return err
}

func (a *API) accountVerificationURL(query url.Values) (string, error) {
	origin, err := url.Parse(a.accountsOrigin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || origin.Path != "" && origin.Path != "/" {
		return "", fmt.Errorf("verification service unavailable")
	}
	origin.Path = "/verify-email"
	origin.RawQuery = query.Encode()
	return origin.String(), nil
}
