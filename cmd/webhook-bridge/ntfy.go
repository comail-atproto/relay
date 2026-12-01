// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ntfyClient uses the same HTTP Basic credentials as the infrastructure
// alerters: comail-deploy-bot with a SOPS-managed token as its password.
type ntfyClient struct {
	url   string
	token string // loaded at construction time; empty == anonymous
	hc    *http.Client
}

// newNtfyClient reads the configured token once and rejects unreadable or empty
// auth files at startup. An absent authFile permits anonymous posting.
// Token rotation requires a service restart.
func newNtfyClient(url, authFile string) (*ntfyClient, error) {
	c := &ntfyClient{
		url: url,
		hc:  &http.Client{Timeout: 10 * time.Second},
	}
	if authFile != "" {
		raw, err := os.ReadFile(authFile)
		if err != nil {
			return nil, fmt.Errorf("read ntfy auth file %s: %w", authFile, err)
		}
		tok := strings.TrimRight(string(raw), "\r\n")
		if tok == "" {
			return nil, fmt.Errorf("ntfy auth file %s is empty (expected bearer token; empty file silently degrades to anonymous and ntfy rejects with 401 — fix the SOPS-managed secret)", authFile)
		}
		c.token = tok
	}
	return c, nil
}

func (c *ntfyClient) Post(ctx context.Context, a alert) error {
	if c == nil || c.url == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, strings.NewReader(a.Body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Title", a.Title)
	if a.Priority != "" {
		req.Header.Set("Priority", a.Priority)
	}
	if a.Tags != "" {
		req.Header.Set("Tags", a.Tags)
	}
	if c.token != "" {
		req.SetBasicAuth("comail-deploy-bot", c.token)
	}

	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("ntfy returned %d", resp.StatusCode)
	}
	return nil
}
