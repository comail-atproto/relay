// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	stdsmtp "net/smtp"
	"strconv"
	"strings"
	"time"
)

// DownstreamSMTPRoute sends one exact recipient domain to an independently
// operated SMTP server. Address is a host:port dial target; TLSServerName is
// the independently verified certificate name, never derived from the peer.
type DownstreamSMTPRoute struct {
	Domain        string `json:"domain"`
	Address       string `json:"address"`
	TLSServerName string `json:"tlsServerName"`
}

func validDownstreamName(name string) bool {
	if name == "" || len(name) > 253 || net.ParseIP(name) != nil || strings.ToLower(name) != name {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ValidateDownstreamSMTPRoutes rejects ambiguous ownership and unsafe targets
// before the listener accepts mail. The Relay's own domain retains its system
// bounce/operator classification and cannot be replaced by a route.
func ValidateDownstreamSMTPRoutes(routes []DownstreamSMTPRoute, relayDomain string) error {
	seen := make(map[string]bool, len(routes))
	for _, route := range routes {
		if !validDownstreamName(route.Domain) || route.Domain == strings.ToLower(relayDomain) || seen[route.Domain] {
			return fmt.Errorf("invalid or duplicate downstream SMTP domain %q", route.Domain)
		}
		seen[route.Domain] = true
		host, port, err := net.SplitHostPort(route.Address)
		if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n/%") || !validDownstreamName(route.TLSServerName) {
			return errors.New("invalid downstream SMTP address or TLS server name")
		}
		if ip := net.ParseIP(host); ip != nil && (ip.IsUnspecified() || ip.IsMulticast()) {
			return errors.New("invalid downstream SMTP address host")
		} else if ip == nil && !validDownstreamName(host) {
			return errors.New("invalid downstream SMTP address host")
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("invalid downstream SMTP port")
		}
	}
	return nil
}

// sendDownstreamSMTP returns only after the downstream DATA response. Once
// DATA has returned 250, closing the connection cannot revoke that acceptance;
// waiting for QUIT would instead introduce an avoidable timeout ambiguity.
func sendDownstreamSMTP(ctx context.Context, route DownstreamSMTPRoute, from, to string, raw []byte, tlsConfig *tls.Config) error {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", route.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	client, err := stdsmtp.NewClient(conn, route.TLSServerName)
	if err != nil {
		return err
	}
	defer client.Close()
	config := &tls.Config{ServerName: route.TLSServerName, MinVersion: tls.VersionTLS12}
	if tlsConfig != nil {
		config = tlsConfig.Clone()
		config.ServerName = route.TLSServerName
		if config.MinVersion < tls.VersionTLS12 {
			config.MinVersion = tls.VersionTLS12
		}
	}
	if err := client.StartTLS(config); err != nil {
		// STARTTLS support, certificate validity and handshake availability are
		// transport conditions. Even a peer's 5xx here is not a permanent
		// rejection of this recipient.
		return errors.New("downstream STARTTLS unavailable")
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(raw); err != nil {
		return err
	}
	return writer.Close()
}
