// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"regexp"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

var bounceStatusPattern = regexp.MustCompile(`\b[45]\.[0-9]{1,3}\.[0-9]{1,3}\b`)

// BounceEnhancedStatus keeps the receiver's detailed status code when it agrees
// with the SMTP result. DNS and connection failures remain temporary failures
// even after Relay stops retrying.
func BounceEnhancedStatus(smtpCode int, diagnostic string) string {
	class := "4"
	if smtpCode >= 500 && smtpCode < 600 {
		class = "5"
	}
	if status := bounceStatusPattern.FindString(diagnostic); strings.HasPrefix(status, class+".") {
		return status
	}
	return class + ".0.0"
}

// ApplicationBounceDecision applies operator controls and the owner's saved
// choice. Existing operator-authorized accounts retain the legacy path until
// their owner saves a preference.
func ApplicationBounceDecision(ctx context.Context, store *relaystore.Store, did string) (bool, *relaystore.ApplicationBouncePreference, error) {
	preference, err := store.GetApplicationBouncePreference(ctx, did)
	if err != nil {
		return false, nil, err
	}
	if preference == nil {
		return featureflags.OnFor(ctx, featureflags.ApplicationBounces, did), nil, nil
	}
	enabled := preference.Enabled && featureflags.ApplicationBounceOwnersManage() &&
		featureflags.On(ctx, featureflags.ApplicationBouncePreferences)
	return enabled, preference, nil
}

// BuildApplicationBounce keeps the application's original return address so it
// can identify the failed message. The report excludes the original body and
// keeps the same Message-ID on retry, so Discourse can avoid counting it twice
// if its HTTP response is lost.
func BuildApplicationBounce(b relaystore.ApplicationBounceReport, relayDomain string) ([]byte, error) {
	if relayDomain == "" {
		relayDomain = "relay.invalid"
	}
	for _, address := range []string{b.ReturnPath, b.Recipient, "mailer-daemon@" + relayDomain} {
		parsed, err := mail.ParseAddress(address)
		if err != nil || parsed.Address != address || strings.ContainsAny(address, "\r\n") {
			return nil, fmt.Errorf("invalid bounce report address")
		}
	}
	statusFields := strings.Fields(b.Status)
	if len(statusFields) == 0 || strings.ContainsAny(b.Status, "\r\n") || bounceStatusPattern.FindString(statusFields[0]) != statusFields[0] {
		return nil, fmt.Errorf("invalid bounce report status")
	}
	status := statusFields[0]
	if strings.ContainsAny(b.MessageID, "\r\n") {
		return nil, fmt.Errorf("invalid original Message-ID")
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	boundary := fmt.Sprintf("comail-bounce-%d", b.MessageRowID)
	if err := mw.SetBoundary(boundary); err != nil {
		return nil, err
	}
	part, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}})
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprint(part, "Delivery failed. Comail has stopped retrying this message.\r\n"); err != nil {
		return nil, err
	}
	part, err = mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"message/delivery-status"}})
	if err != nil {
		return nil, err
	}
	diagnostic := strings.Join(strings.Fields(b.Diagnostic), " ")
	if len(diagnostic) > 4096 {
		diagnostic = diagnostic[:4096]
	}
	if _, err := fmt.Fprintf(part, "Reporting-MTA: dns; %s\r\n\r\nFinal-Recipient: rfc822; %s\r\nAction: failed\r\nStatus: %s\r\nDiagnostic-Code: smtp; %s\r\nLast-Attempt-Date: %s\r\n", relayDomain, b.Recipient, status, diagnostic, b.FailedAt.Format(time.RFC1123Z)); err != nil {
		return nil, err
	}
	if b.MessageID != "" {
		part, err = mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/rfc822-headers"}})
		if err != nil {
			return nil, err
		}
		if _, err := fmt.Fprintf(part, "Message-ID: %s\r\n\r\n", b.MessageID); err != nil {
			return nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	headers := fmt.Sprintf("From: mailer-daemon@%s\r\nTo: %s\r\nDate: %s\r\nMessage-ID: <comail-bounce-%d@%s>\r\nSubject: Delivery status notification (failure)\r\nAuto-Submitted: auto-replied\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=\"%s\"\r\n\r\n", relayDomain, b.ReturnPath, b.FailedAt.Format(time.RFC1123Z), b.MessageRowID, relayDomain, boundary)
	return append([]byte(headers), body.Bytes()...), nil
}
