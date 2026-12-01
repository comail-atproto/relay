// SPDX-License-Identifier: AGPL-3.0-or-later

// Command webhook-bridge verifies member-webhook callbacks and forwards bounce
// and complaint alerts to ntfy. Using the public webhook protocol exercises the
// relay's signatures, headers, and delivery path for a Comail-owned account.
// Provision the account's endpoint secret through SOPS.
//
// Wire format:
//
//	POST /v1/comail-webhook
//	  X-Atmos-Signature: t=<unix>,v1=<hex>
//	  X-Atmos-Event: message.bounced | message.complained | message.delivered
//	  X-Atmos-Delivery: <delivery-id>
//	  Body: webhook payload from pkg/webhooks/emitter.go
//	GET /healthz: unauthenticated 200 "ok" for Gatus
//
// Alert routing:
//
//	message.bounced (smtpCode >= 500): default priority, tags=email,bounce
//	message.bounced (exhausted 4xx): log only
//	message.complained: high priority, tags=email,complaint,important
//	message.delivered: log only (high-volume)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/buildinfo"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/webhooks"
)

// inflightShutdownTimeout allows the ntfy client's ten-second timeout plus
// slack. It bounds the alert drain after HTTP shutdown, within systemd's
// default ninety-second stop timeout.
const inflightShutdownTimeout = 12 * time.Second

// signatureTolerance bounds how stale a payload's timestamp may be
// before Verify rejects it. Five minutes is enough that clock skew on
// the relay's clock doesn't kill legitimate deliveries, but short
// enough that a captured request can't be replayed indefinitely.
const signatureTolerance = 5 * time.Minute

// payload decodes the public webhook format without coupling the bridge
// to the emitter's store dependencies.
type payload struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"`
	CreatedAt    string         `json:"createdAt"`
	MemberDID    string         `json:"memberDid"`
	MemberDomain string         `json:"memberDomain"`
	Data         map[string]any `json:"data"`
}

type alertSink interface {
	Post(ctx context.Context, a alert) error
}

// alert is the ntfy-shaped payload the dispatcher hands to the sink.
type alert struct {
	Title    string
	Body     string
	Priority string // ntfy priority: "min", "low", "default", "high", "max"
	Tags     string // comma-separated ntfy tags
}

type handler struct {
	secret []byte
	sink   alertSink
	now    func() time.Time

	// Track alert posts that outlive the HTTP response so shutdown can drain
	// them. Tests may omit tracking through the nil-safe helpers.
	inflight *sync.WaitGroup
}

func (h *handler) inflightAdd() {
	if h.inflight != nil {
		h.inflight.Add(1)
	}
}

func (h *handler) inflightDone() {
	if h.inflight != nil {
		h.inflight.Done()
	}
}

func (h *handler) healthz(w http.ResponseWriter, _ *http.Request) {
	_, _ = io.WriteString(w, "ok")
}

func (h *handler) receive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1 MiB
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	sigHeader := r.Header.Get("X-Atmos-Signature")
	if err := webhooks.Verify(h.secret, sigHeader, body, h.now(), signatureTolerance); err != nil {
		log.Printf("bridge.reject: delivery=%s event=%s err=%v",
			r.Header.Get("X-Atmos-Delivery"), r.Header.Get("X-Atmos-Event"), err)
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	var p payload
	if err := json.Unmarshal(body, &p); err != nil {
		log.Printf("bridge.reject: delivery=%s parse_error=%v",
			r.Header.Get("X-Atmos-Delivery"), err)
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}

	// Prefer the header event type and log any disagreement with the body.
	eventType := r.Header.Get("X-Atmos-Event")
	if eventType == "" {
		eventType = p.Type
	} else if p.Type != "" && p.Type != eventType {
		log.Printf("bridge.warn: delivery=%s header_event=%s body_type=%s mismatch",
			p.ID, eventType, p.Type)
	}

	a, fire := route(eventType, p)
	log.Printf("bridge.accept: delivery=%s event=%s did=%s domain=%s fire=%v",
		p.ID, eventType, p.MemberDID, p.MemberDomain, fire)
	if fire && h.sink != nil {
		// Acknowledge before posting so ntfy latency does not consume the relay's
		// dispatch budget. Post failures are logged, without webhook retries.
		// Register before responding so shutdown tracks acknowledged alerts.
		h.inflightAdd()
		w.WriteHeader(http.StatusOK)
		go func() {
			defer h.inflightDone()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := h.sink.Post(ctx, a); err != nil {
				log.Printf("bridge.ntfy.error: delivery=%s err=%v", p.ID, err)
			}
		}()
		return
	}
	w.WriteHeader(http.StatusOK)
}

// route selects bounce and complaint alerts. Other events are log-only.
func route(eventType string, p payload) (alert, bool) {
	switch eventType {
	case "message.delivered":
		// Delivery events are too frequent for individual operator alerts.
		return alert{}, false

	case "message.bounced":
		smtp := smtpCode(p.Data)
		if smtp < 500 {
			// 4xx that exhausted the retry budget. Worth knowing about
			// but not page-worthy — the relay logs already carry the
			// per-attempt diagnostic, and a recipient MX that's been
			// down for hours is operator-visible elsewhere.
			return alert{}, false
		}
		return alert{
			Title:    fmt.Sprintf("comail bounce: %s", p.MemberDomain),
			Body:     bounceBody(p),
			Priority: "default",
			Tags:     "email,bounce",
		}, true

	case "message.complained":
		return alert{
			Title:    fmt.Sprintf("comail complaint: %s", p.MemberDomain),
			Body:     complaintBody(p),
			Priority: "high",
			Tags:     "email,complaint,important",
		}, true
	}

	// Unknown events stay visible in logs without sending operator alerts.
	log.Printf("bridge.unknown_event: type=%s delivery=%s", eventType, p.ID)
	return alert{}, false
}

func bounceBody(p payload) string {
	var b strings.Builder
	fmt.Fprintf(&b, "domain: %s\n", p.MemberDomain)
	if v, ok := p.Data["recipient"].(string); ok && v != "" {
		fmt.Fprintf(&b, "recipient: %s\n", v)
	}
	if v, ok := p.Data["bounceType"].(string); ok && v != "" {
		fmt.Fprintf(&b, "type: %s\n", v)
	}
	if v := smtpCode(p.Data); v > 0 {
		fmt.Fprintf(&b, "smtp: %d\n", v)
	}
	if v, ok := p.Data["diagnostic"].(string); ok && v != "" {
		fmt.Fprintf(&b, "diagnostic: %s\n", v)
	}
	return strings.TrimSpace(b.String())
}

func complaintBody(p payload) string {
	var b strings.Builder
	fmt.Fprintf(&b, "domain: %s\n", p.MemberDomain)
	if v, ok := p.Data["recipientDomain"].(string); ok && v != "" {
		fmt.Fprintf(&b, "recipient domain: %s\n", v)
	}
	if v, ok := p.Data["feedbackType"].(string); ok && v != "" {
		fmt.Fprintf(&b, "feedback: %s\n", v)
	}
	if v, ok := p.Data["provider"].(string); ok && v != "" {
		fmt.Fprintf(&b, "provider: %s\n", v)
	}
	if v, ok := p.Data["arrival"].(string); ok && v != "" {
		fmt.Fprintf(&b, "arrival: %s\n", v)
	}
	return strings.TrimSpace(b.String())
}

// smtpCode pulls data.smtpCode out of the JSON payload regardless of
// whether json.Unmarshal landed it as float64 (the default) or — for a
// future caller that uses json.Number — as int / json.Number. Returns
// 0 when missing or unparseable so callers can route on "no code"
// without a nil check.
func smtpCode(data map[string]any) int {
	v, ok := data["smtpCode"]
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0
		}
		return int(i)
	}
	return 0
}

func main() {
	addr := flag.String("addr", ":8085", "HTTP listen address")
	secretPath := flag.String("secret-file", "", "path to the shared HMAC secret (one line, raw bytes)")
	flag.Parse()

	if *secretPath == "" {
		log.Fatal("-secret-file is required (the per-endpoint HMAC secret from /account/webhooks)")
	}
	secret, err := os.ReadFile(*secretPath)
	if err != nil {
		log.Fatalf("read secret file %s: %v", *secretPath, err)
	}
	// Strip trailing newline so a `echo "secret" > /etc/secret`
	// authored secret matches a `printf '%s' "$secret"` authored one.
	secret = []byte(strings.TrimRight(string(secret), "\r\n"))
	if len(secret) == 0 {
		log.Fatalf("secret file %s is empty", *secretPath)
	}

	ntfyURL := os.Getenv("COMAIL_BRIDGE_NTFY_URL")
	ntfyAuthFile := os.Getenv("COMAIL_BRIDGE_NTFY_AUTH_FILE")
	var sink alertSink
	if ntfyURL != "" {
		nc, err := newNtfyClient(ntfyURL, ntfyAuthFile)
		if err != nil {
			log.Fatalf("bridge.startup: ntfy client: %v", err)
		}
		sink = nc
		log.Printf("bridge.startup: ntfy sink wired url_host=%s auth=%v", loghash.RedactURL(ntfyURL), ntfyAuthFile != "")
	} else {
		log.Printf("bridge.startup: COMAIL_BRIDGE_NTFY_URL not set — alerts will log only")
	}

	var inflight sync.WaitGroup
	h := &handler{
		secret:   secret,
		sink:     sink,
		now:      func() time.Time { return time.Now().UTC() },
		inflight: &inflight,
	}
	mux := newBridgeMux(h)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	log.Printf("bridge.listen: addr=%s", *addr)

	select {
	case <-ctx.Done():
		log.Printf("bridge.shutdown: signal=%v", ctx.Err())
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("bridge.shutdown.error: %v", err)
		}
		// HTTP shutdown waits for handlers, but acknowledged alert posts may
		// outlive them. Drain those posts with a bounded timeout before exiting.
		drained := make(chan struct{})
		go func() { inflight.Wait(); close(drained) }()
		select {
		case <-drained:
			log.Printf("bridge.shutdown.inflight_drained")
		case <-time.After(inflightShutdownTimeout):
			log.Printf("bridge.shutdown.inflight_timeout: alerts in-flight at exit may be lost")
		}
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("bridge.listen.error: %v", err)
		}
	}
}

func newBridgeMux(h *handler) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/comail-webhook", h.receive)
	mux.HandleFunc("/healthz", h.healthz)
	mux.HandleFunc("/version", buildinfo.Handler("webhook-bridge"))
	return mux
}
