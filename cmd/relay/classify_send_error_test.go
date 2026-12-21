// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"net/http"
	"testing"

	"github.com/emersion/go-smtp"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestClassifySendError(t *testing.T) {
	dkimErr := &smtp.SMTPError{
		Code:         550,
		EnhancedCode: smtp.EnhancedCode{5, 7, 5},
		Message:      "DKIM DNS records do not match — update your DNS TXT records before sending (see domain page for correct values)",
	}
	recipientDomainErr := &smtp.SMTPError{
		Code:         556,
		EnhancedCode: smtp.EnhancedCode{5, 1, 10},
		Message:      "Recipient domain does not accept mail",
	}
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"dkim_dns_mismatch", dkimErr, http.StatusUnprocessableEntity, "DKIM_DNS_MISMATCH"},
		{"recipient_domain_nonmail", recipientDomainErr, http.StatusUnprocessableEntity, "INVALID_RECIPIENT_DOMAIN"},
		{"dkim_dns_wrapped", errors.New("send precheck: " + dkimErr.Error()), http.StatusUnprocessableEntity, "DKIM_DNS_MISMATCH"},
		{"label_denied", errors.New("no valid label"), http.StatusForbidden, "LABEL_DENIED"},
		{"suspended", errors.New("account suspended"), http.StatusForbidden, "SUSPENDED"},
		{"queue_full", errors.New("queue full"), http.StatusServiceUnavailable, "QUEUE_FULL"},
		{"all_recipients_suppressed", newSubmissionGateError(
			submissionGateAllRecipientsSuppressed, 550, smtp.EnhancedCode{5, 7, 1},
			"All recipients have unsubscribed",
		), http.StatusUnprocessableEntity, "ALL_RECIPIENTS_SUPPRESSED"},
		{"credit_budget_unavailable", relaystore.ErrCreditBudgetUnavailable, http.StatusServiceUnavailable, "TEMPORARILY_UNAVAILABLE"},
		{"insufficient_credits", relaystore.ErrInsufficientCredits, http.StatusPaymentRequired, "INSUFFICIENT_CREDITS"},
		{"generic_stays_500", errors.New("some unexpected store failure"), http.StatusInternalServerError, "INTERNAL_ERROR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifySendError(tc.err)
			if got.status != tc.wantStatus || got.code != tc.wantCode {
				t.Errorf("classifySendError(%q) = {%d, %q}, want {%d, %q}",
					tc.err, got.status, got.code, tc.wantStatus, tc.wantCode)
			}
		})
	}
}
