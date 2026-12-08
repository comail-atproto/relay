// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/fsprivacy"
)

const pdsSubmissionMethod = "email.atmos.submitPdsMessage"
const pdsCapabilitiesMethod = "email.atmos.pdsSubmissionCapabilities"
const pdsAllowanceMethod = "email.atmos.pdsSendingAllowance"

func (h *submissionHandler) authenticatePDSRequest(r *http.Request) error {
	return h.authenticatePDSRequestFor(r, pdsSubmissionMethod)
}

func (h *submissionHandler) authenticatePDSRequestFor(r *http.Request, method string) error {
	if h.serviceAuth == nil || h.pdsInboxIssuer == "" {
		return errors.New("PDS submission is not configured")
	}
	authorization := r.Header.Get("Authorization")
	if !strings.HasPrefix(authorization, "Bearer ") {
		return errors.New("authentication failed")
	}
	_, err := h.serviceAuth.VerifyForIssuer(r.Context(), strings.TrimPrefix(authorization, "Bearer "), method, h.pdsInboxIssuer)
	if err != nil {
		return errors.New("authentication failed")
	}
	return nil
}

func (h *submissionHandler) configurePDSSubmission(cfg *RelayConfig) error {
	if cfg.PrepareInboxDeliverySenders && cfg.PDSHostedDomainOwner != "" {
		return errors.New("prepare Inbox delivery storage before configuring its signer")
	}
	if err := h.configurePDSHost(cfg); err != nil {
		return err
	}
	if cfg.PrepareInboxDeliverySenders {
		return h.store.EnableInboxDeliverySenders(context.Background())
	}
	return nil
}

func (h *submissionHandler) configurePDSHost(cfg *RelayConfig) error {
	if cfg.PDSHostedDomainOwner == "" && cfg.PDSInboxIssuer == "" && cfg.PDSSubmissionHost == "" && cfg.PDSSubmissionRelayTokenFile == "" {
		return nil
	}
	if !didpkg.Valid(cfg.PDSInboxIssuer) || cfg.PDSSubmissionHost == "" || cfg.PDSSubmissionRelayTokenFile == "" || h.serviceAuth == nil {
		return errors.New("incomplete PDS submission configuration")
	}
	path := cfg.PDSSubmissionRelayTokenFile
	info, err := os.Lstat(path)
	if !filepath.IsAbs(path) || err != nil || !info.Mode().IsRegular() || !fsprivacy.Private(info.Mode(), 0o177) {
		return errors.New("cannot read PDS submission credential")
	}
	file, err := os.Open(path)
	if err != nil {
		return errors.New("cannot read PDS submission credential")
	}
	opened, statErr := file.Stat()
	if statErr != nil || !opened.Mode().IsRegular() || !fsprivacy.Private(opened.Mode(), 0o177) || !os.SameFile(info, opened) {
		_ = file.Close()
		return errors.New("unsafe PDS submission credential")
	}
	secret, err := io.ReadAll(io.LimitReader(file, 16385))
	closeErr := file.Close()
	if err != nil || closeErr != nil || len(secret) > 16384 {
		clear(secret)
		return errors.New("cannot read PDS submission credential")
	}
	defer clear(secret)
	token := strings.TrimSpace(string(secret))
	if len(token) < 32 || strings.ContainsAny(token, " \t\r\n") {
		return errors.New("invalid PDS submission credential")
	}
	host, err := newPDSHost(cfg.PDSSubmissionHost, token, nil)
	if err != nil {
		return err
	}
	if cfg.PDSHostedDomainOwner != "" {
		if !didpkg.Valid(cfg.PDSHostedDomainOwner) || cfg.IsStaging() {
			return errors.New("invalid hosted mailbox configuration")
		}
		if !h.store.InboxDeliverySendersEnabled() {
			return errors.New("prepare Inbox delivery storage before enabling the signer")
		}
	}
	h.pdsInboxIssuer = cfg.PDSInboxIssuer
	h.pdsHost = host
	return nil
}
