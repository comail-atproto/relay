// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// The VERP canary proves the real public bounce path rather than inferring
// health from organic bounces. It resolves the relay domain's public MX,
// opens an SMTP transaction to port 25, and sends DATA to a short-lived,
// HMAC-authenticated reserved VERP recipient. The inbound path recognizes
// that marker before member lookup and records only the verp_canary metric.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/smtp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	verpCanaryMarker       = "canary"
	verpCanaryMaxAge       = 12 * time.Hour
	verpCanaryFutureSkew   = 5 * time.Minute
	verpCanaryInitialDelay = 90 * time.Second
	verpCanaryInterval     = 6 * time.Hour
	verpCanarySendTimeout  = 45 * time.Second
)

// CanaryReturnPath creates a signed, short-lived recipient reserved for the
// synthetic pipeline probe. The recipient-token field is the issuance Unix
// timestamp; it is covered by the existing VERP HMAC and checked separately
// at ingest so replaying an old observed canary cannot mask a later outage.
func (v *VERPSigner) CanaryReturnPath(relayDomain string) string {
	now := v.now()
	issuedToken := fmt.Sprintf("%016x", uint64(now.Unix()))
	ts := verpEncodeTimestamp(now)
	tag := v.verpTag(ts, verpCanaryMarker, issuedToken)
	return fmt.Sprintf("bounces+%s+%s+%s+%s@%s",
		verpCanaryMarker, issuedToken, ts, tag, relayDomain)
}

func (v *VERPSigner) verifyCanaryFields(memberHash, issuedToken string) error {
	if memberHash != verpCanaryMarker {
		return errors.New("verp canary: wrong marker")
	}
	if len(issuedToken) != 16 {
		return errors.New("verp canary: invalid issuance token")
	}
	issuedUnix, err := strconv.ParseUint(issuedToken, 16, 63)
	if err != nil {
		return fmt.Errorf("verp canary: decode issuance token: %w", err)
	}
	age := v.now().Sub(time.Unix(int64(issuedUnix), 0))
	if age > verpCanaryMaxAge {
		return errors.New("verp canary: token expired")
	}
	if age < -verpCanaryFutureSkew {
		return errors.New("verp canary: token issued in the future")
	}
	return nil
}

// VERPCanaryConfig supplies the signer and relay domain. LookupMX and
// DeliverSMTP are seams for deterministic tests; production leaves them nil.
type VERPCanaryConfig struct {
	Signer *VERPSigner
	Domain string

	InitialDelay time.Duration
	Interval     time.Duration
	LookupMX     func(context.Context, string) ([]*net.MX, error)
	DeliverSMTP  func(context.Context, string, string, string, []byte) error
}

// VERPCanary sends a bounded synthetic probe through the public MX path.
type VERPCanary struct {
	signer       *VERPSigner
	domain       string
	initialDelay time.Duration
	interval     time.Duration
	lookupMX     func(context.Context, string) ([]*net.MX, error)
	deliverSMTP  func(context.Context, string, string, string, []byte) error
}

func NewVERPCanary(cfg VERPCanaryConfig) *VERPCanary {
	initialDelay := cfg.InitialDelay
	if initialDelay <= 0 {
		initialDelay = verpCanaryInitialDelay
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = verpCanaryInterval
	}
	lookupMX := cfg.LookupMX
	if lookupMX == nil {
		lookupMX = net.DefaultResolver.LookupMX
	}
	deliverSMTP := cfg.DeliverSMTP
	if deliverSMTP == nil {
		deliverSMTP = deliverVERPCanarySMTP
	}
	return &VERPCanary{
		signer:       cfg.Signer,
		domain:       strings.TrimSuffix(strings.TrimSpace(cfg.Domain), "."),
		initialDelay: initialDelay,
		interval:     interval,
		lookupMX:     lookupMX,
		deliverSMTP:  deliverSMTP,
	}
}

// Run sends once after a short startup grace period, then every six hours.
// Every attempt is independently time-bounded; a wedged MX cannot wedge the
// scheduler or relay shutdown.
func (c *VERPCanary) Run(ctx context.Context) {
	timer := time.NewTimer(c.initialDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			attemptCtx, cancel := context.WithTimeout(ctx, verpCanarySendTimeout)
			err := c.SendOnce(attemptCtx)
			cancel()
			if err != nil {
				log.Printf("verp_canary.send_failed: error=%v", err)
			} else {
				log.Printf("verp_canary.sent: domain=%s via=public_mx", c.domain)
			}
			timer.Reset(c.interval)
		}
	}
}

// SendOnce resolves every public MX and tries them in preference order until
// an SMTP DATA transaction succeeds.
func (c *VERPCanary) SendOnce(ctx context.Context) error {
	if c.signer == nil {
		return errors.New("verp canary: signer is required")
	}
	if c.domain == "" {
		return errors.New("verp canary: domain is required")
	}
	mxs, err := c.lookupMX(ctx, c.domain)
	if err != nil {
		return fmt.Errorf("verp canary: lookup MX for %s: %w", c.domain, err)
	}
	if len(mxs) == 0 {
		return fmt.Errorf("verp canary: no MX records for %s", c.domain)
	}
	sort.SliceStable(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })

	to := c.signer.CanaryReturnPath(c.domain)
	now := c.signer.now().UTC()
	data := []byte(strings.Join([]string{
		"From: Comail VERP Canary <postmaster@" + c.domain + ">",
		"To: Comail VERP Pipeline <postmaster@" + c.domain + ">",
		"Subject: Comail VERP pipeline canary",
		"Date: " + now.Format(time.RFC1123Z),
		fmt.Sprintf("Message-ID: <verp-canary-%d@%s>", now.Unix(), c.domain),
		"Auto-Submitted: auto-generated",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"Synthetic signed canary for the Comail VERP inbound pipeline.",
		"",
	}, "\r\n"))

	var attempts []error
	for _, mx := range mxs {
		if mx == nil || strings.TrimSpace(mx.Host) == "" {
			continue
		}
		if err := c.deliverSMTP(ctx, mx.Host, "", to, data); err == nil {
			return nil
		} else {
			attempts = append(attempts, fmt.Errorf("%s: %w", mx.Host, err))
		}
	}
	if len(attempts) == 0 {
		return errors.New("verp canary: MX response contained no usable hosts")
	}
	return fmt.Errorf("verp canary: all MX deliveries failed: %w", errors.Join(attempts...))
}

func deliverVERPCanarySMTP(ctx context.Context, mxHost, from, to string, data []byte) error {
	host := strings.TrimSuffix(mxHost, ".")
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, "25"))
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	deadline := time.Now().Add(30 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("SMTP greeting: %w", err)
	}
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
	}
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("MAIL FROM: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("RCPT TO: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("DATA: %w", err)
	}
	if _, err := writer.Write(data); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write DATA: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish DATA: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("QUIT: %w", err)
	}
	return nil
}
