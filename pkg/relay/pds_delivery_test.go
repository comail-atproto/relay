// SPDX-License-Identifier: AGPL-3.0-or-later
package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"regexp"
	"strings"
	"testing"
)

func TestPDSDeliveryRequiresCurrentAuthorization(t *testing.T) {
	dials := 0
	q := NewQueue(nil, QueueConfig{
		ReleaseAuthorizer: func(context.Context, *QueueEntry) error {
			return &ReleaseAuthorizationError{Temporary: true, Err: errors.New("unavailable")}
		},
		LookupMX: func(context.Context, string) ([]*net.MX, error) { dials++; return nil, nil },
	})
	result := q.DeliverPDS(t.Context(), &QueueEntry{MemberDID: "did:plc:member", To: NewRecipientFromEmail("b@example.test")})
	if result.Status != DeliveryStatusAuthorizationDeferred || dials != 0 {
		t.Fatalf("result=%+v lookups=%d", result, dials)
	}
}

func TestPDSDeliveryLogsRetryStage(t *testing.T) {
	for _, stage := range []string{"authorization", "mx_lookup", "connect", "smtp_setup"} {
		t.Run(stage, func(t *testing.T) {
			var output bytes.Buffer
			oldWriter, oldFlags := log.Writer(), log.Flags()
			log.SetOutput(&output)
			log.SetFlags(0)
			t.Cleanup(func() { log.SetOutput(oldWriter); log.SetFlags(oldFlags) })

			privateError := errors.New("private upstream response from secret.example.test")
			q := NewQueue(nil, QueueConfig{
				ReleaseAuthorizer: func(context.Context, *QueueEntry) error {
					if stage == "authorization" {
						return privateError
					}
					return nil
				},
				LookupMX: func(context.Context, string) ([]*net.MX, error) {
					if stage == "mx_lookup" {
						return nil, privateError
					}
					return []*net.MX{{Host: "secret.example.test"}}, nil
				},
				DialMX: func(context.Context, string) (net.Conn, error) {
					if stage == "connect" {
						return nil, &net.OpError{Op: "dial", Err: privateError}
					}
					client, server := net.Pipe()
					server.Close()
					return client, nil
				},
			})
			result := q.DeliverPDS(t.Context(), &QueueEntry{MemberDID: "did:plc:private", From: "sender@example.test", To: NewRecipientFromEmail("recipient@example.test"), Data: []byte("private mail")})
			wantStatus := "deferred"
			if stage == "authorization" {
				wantStatus = DeliveryStatusAuthorizationDeferred
			}
			if result.Status != wantStatus || result.SMTPCode != 0 {
				t.Fatalf("status %q, SMTP code %d", result.Status, result.SMTPCode)
			}
			want := regexp.MustCompile("^delivery[.]pds_retry: stage=" + stage + " smtp_code=0 elapsed_ms=[0-9]+\n$")
			if !want.MatchString(output.String()) {
				t.Errorf("unexpected diagnostic: %q", output.String())
			}
		})
	}
}

func TestPDSDeliveryKeepsTemporarySMTPCode(t *testing.T) {
	inbox := startMockSMTP(t, mockBehavior{dataCode: 451})
	defer inbox.close()
	result := deliverPDSMessageWith(t.Context(), &QueueEntry{From: "a@example.test", To: NewRecipientFromEmail("b@example.test"), Data: []byte("Subject: test\r\n\r\nbody\r\n")}, "relay.example.test", func(context.Context, string) ([]*net.MX, error) {
		return []*net.MX{{Host: "mx.example.test"}}, nil
	}, dialTo(inbox.addr), nil)
	if result.Status != "deferred" || result.SMTPCode != 451 || result.retryStage != "smtp" {
		t.Fatalf("result=%+v", result)
	}
}

func TestPDSDeliveryRecordsOnlyCertainFinalResults(t *testing.T) {
	for _, tc := range []struct {
		status string
		want   int
	}{{"sent", 1}, {"bounced", 1}, {DeliveryStatusUncertain, 0}, {"deferred", 0}} {
		t.Run(tc.status, func(t *testing.T) {
			calls := 0
			q := NewQueue(func(DeliveryResult) { calls++ }, QueueConfig{ReleaseAuthorizer: func(context.Context, *QueueEntry) error { return nil }})
			q.pdsDeliverFunc = func(context.Context, *QueueEntry, string) DeliveryResult { return DeliveryResult{Status: tc.status} }
			q.DeliverPDS(t.Context(), &QueueEntry{MemberDID: "did:plc:member", To: NewRecipientFromEmail("b@example.test")})
			if calls != tc.want {
				t.Fatalf("callbacks=%d want=%d", calls, tc.want)
			}
		})
	}
}

func TestPDSDeliveryDoesNotRetryLostDataResponse(t *testing.T) {
	dials := 0
	dial := func(context.Context, string) (net.Conn, error) {
		dials++
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r := bufio.NewReader(server)
			fmt.Fprint(server, "220 mx.example.test ESMTP\r\n")
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				switch {
				case strings.HasPrefix(line, "EHLO "):
					fmt.Fprint(server, "250 mx.example.test\r\n")
				case strings.HasPrefix(line, "MAIL FROM:"):
					fmt.Fprint(server, "250 ok\r\n")
				case strings.HasPrefix(line, "RCPT TO:"):
					fmt.Fprint(server, "250 ok\r\n")
				case strings.HasPrefix(line, "DATA"):
					fmt.Fprint(server, "354 send\r\n")
					for {
						line, err = r.ReadString('\n')
						if err != nil || line == ".\r\n" {
							break
						}
					}
					return
				default:
					io.WriteString(server, "500 invalid\r\n")
				}
			}
		}()
		return client, nil
	}
	result := deliverPDSMessageWith(t.Context(), &QueueEntry{From: "a@example.test", To: NewRecipientFromEmail("b@example.test"), Data: []byte("Subject: test\r\n\r\nbody\r\n")}, "relay.example.test", func(context.Context, string) ([]*net.MX, error) {
		return []*net.MX{{Host: "first.example.test"}, {Host: "second.example.test"}}, nil
	}, dial, nil)
	if result.Status != DeliveryStatusUncertain || dials != 1 {
		t.Fatalf("result=%+v dials=%d", result, dials)
	}
}

func TestPDSDeliveryDSNNegotiation(t *testing.T) {
	for _, supported := range []bool{true, false} {
		t.Run(fmt.Sprint(supported), func(t *testing.T) {
			commands := make(chan []string, 1)
			dial := func(context.Context, string) (net.Conn, error) {
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					r := bufio.NewReader(server)
					seen := []string{}
					defer func() { commands <- seen }()
					fmt.Fprint(server, "220 mx.example.test ESMTP\r\n")
					for {
						line, err := r.ReadString('\n')
						if err != nil {
							return
						}
						seen = append(seen, strings.TrimSpace(line))
						switch {
						case strings.HasPrefix(line, "EHLO "):
							if supported {
								fmt.Fprint(server, "250-mx.example.test\r\n250 DSN\r\n")
							} else {
								fmt.Fprint(server, "250 mx.example.test\r\n")
							}
						case strings.HasPrefix(line, "MAIL FROM:"):
							fmt.Fprint(server, "250 ok\r\n")
						case strings.HasPrefix(line, "RCPT TO:"):
							fmt.Fprint(server, "250 ok\r\n")
						case strings.HasPrefix(line, "DATA"):
							fmt.Fprint(server, "354 go\r\n")
							for {
								line, err = r.ReadString('\n')
								if err != nil {
									return
								}
								if line == ".\r\n" {
									break
								}
							}
							fmt.Fprint(server, "250 accepted\r\n")
							return
						default:
							return
						}
					}
				}()
				return client, nil
			}
			code, _, err := deliverToMXWithDSN(t.Context(), "mx.example.test", "a@example.test", "b@example.test", []byte("Subject: test\r\n\r\nbody\r\n"), "relay.example.test", dial, []string{"FAILURE", "DELAY"})
			seen := <-commands
			joined := strings.Join(seen, "\n")
			if !strings.Contains(joined, "EHLO relay.example.test") {
				t.Fatalf("commands=%v", seen)
			}
			if supported {
				if err != nil || code != 250 || !strings.Contains(joined, "RCPT TO:<b@example.test> NOTIFY=FAILURE,DELAY") {
					t.Fatalf("commands=%v code=%d err=%v", seen, code, err)
				}
			} else if err == nil || strings.Contains(joined, "MAIL FROM:") {
				t.Fatalf("unsupported DSN was sent: commands=%v err=%v", seen, err)
			}
		})
	}
}

func TestPDSDeliveryDSNOverSTARTTLS(t *testing.T) {
	cert, err := generateTestCert()
	if err != nil {
		t.Fatal(err)
	}
	commands := make(chan []string, 1)
	dial := func(context.Context, string) (net.Conn, error) {
		client, raw := net.Pipe()
		go func() {
			defer raw.Close()
			conn := net.Conn(raw)
			reader := bufio.NewReader(conn)
			seen := []string{}
			defer func() { commands <- seen }()
			fmt.Fprint(conn, "220 mx.example.test ESMTP\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				seen = append(seen, strings.TrimSpace(line))
				switch {
				case strings.HasPrefix(line, "EHLO "):
					fmt.Fprint(conn, "250-mx.example.test\r\n250-STARTTLS\r\n250 DSN\r\n")
				case line == "STARTTLS\r\n":
					fmt.Fprint(conn, "220 ready\r\n")
					tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
					if tlsConn.Handshake() != nil {
						return
					}
					conn = tlsConn
					reader = bufio.NewReader(conn)
				case strings.HasPrefix(line, "MAIL FROM:"):
					fmt.Fprint(conn, "250 ok\r\n")
				case strings.HasPrefix(line, "RCPT TO:"):
					fmt.Fprint(conn, "250 ok\r\n")
				case line == "DATA\r\n":
					fmt.Fprint(conn, "354 go\r\n")
					for {
						line, err = reader.ReadString('\n')
						if err != nil {
							return
						}
						if line == ".\r\n" {
							break
						}
					}
					fmt.Fprint(conn, "250 accepted\r\n")
					return
				default:
					return
				}
			}
		}()
		return client, nil
	}
	code, outcome, err := deliverToMXWithDSN(t.Context(), "mx.example.test", "a@example.test", "b@example.test", []byte("Subject: test\r\n\r\nbody\r\n"), "relay.example.test", dial, []string{"FAILURE"})
	seen := <-commands
	joined := strings.Join(seen, "\n")
	if err != nil || code != 250 || outcome != tlsOutcomeUnverified || strings.Count(joined, "EHLO relay.example.test") != 2 || !strings.Contains(joined, "RCPT TO:<b@example.test> NOTIFY=FAILURE") {
		t.Fatalf("commands=%v code=%d tls=%s err=%v", seen, code, outcome, err)
	}
}

func TestPDSDeliveryRejectsMissingSMTPUTF8BeforeEnvelope(t *testing.T) {
	seen := make(chan []string, 1)
	dial := func(context.Context, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r := bufio.NewReader(server)
			commands := []string{}
			defer func() { seen <- commands }()
			fmt.Fprint(server, "220 mx.example.test ESMTP\r\n")
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				commands = append(commands, strings.TrimSpace(line))
				if strings.HasPrefix(line, "EHLO ") {
					fmt.Fprint(server, "250 mx.example.test\r\n")
				} else {
					return
				}
			}
		}()
		return client, nil
	}
	_, _, err := deliverToMXWithDSN(t.Context(), "mx.example.test", "a@example.test", "böb@example.test", []byte("Subject: test\r\n\r\nbody\r\n"), "relay.example.test", dial, nil)
	commands := <-seen
	if err == nil || strings.Contains(strings.Join(commands, "\n"), "MAIL FROM:") {
		t.Fatalf("commands=%v err=%v", commands, err)
	}
}

func TestPDSDeliveryAcceptsOnlyExclusiveDSNNever(t *testing.T) {
	calls := 0
	dial := func(context.Context, string) (net.Conn, error) { calls++; return nil, errors.New("dial stopped") }
	_, _, err := deliverToMXWithDSN(t.Context(), "mx.example.test", "a@example.test", "b@example.test", []byte("Subject: test\r\n\r\nbody"), "relay.example.test", dial, []string{"NEVER"})
	if err == nil || calls != 1 {
		t.Fatalf("valid NEVER rejected before dialing: calls=%d err=%v", calls, err)
	}
	calls = 0
	_, _, err = deliverToMXWithDSN(t.Context(), "mx.example.test", "a@example.test", "b@example.test", []byte("Subject: test\r\n\r\nbody"), "relay.example.test", dial, []string{"NEVER", "FAILURE"})
	if err == nil || calls != 0 {
		t.Fatalf("mixed NEVER was not rejected: calls=%d err=%v", calls, err)
	}
}

func deliverToMXWithDSN(ctx context.Context, mxHost, from, to string, data []byte, relayDomain string, dialMX func(context.Context, string) (net.Conn, error), notify []string) (int, string, error) {
	var session mxSession
	defer session.close()
	return session.deliver(ctx, mxHost, from, to, data, relayDomain, dialMX, notify, true)
}

func TestPDSRechecksProviderHoldOnOpenConnection(t *testing.T) {
	mx := startMockSMTP(t, mockBehavior{})
	defer mx.close()
	gate := &fakeProviderHoldGate{holdID: 42}
	var domain PDSDeliveryDomain
	defer domain.Close()
	lookups := 0
	deliver := func(recipient string) DeliveryResult {
		return deliverPDSMessageWith(t.Context(), &QueueEntry{PDSDomain: &domain, From: "sender@example.test", To: NewRecipientFromEmail(recipient), Data: []byte("Subject: test\r\n\r\nbody")}, "relay.example", func(context.Context, string) ([]*net.MX, error) {
			lookups++
			return []*net.MX{{Host: "mx.mail.protection.outlook.com."}}, nil
		}, dialTo(mx.addr), gate)
	}
	if got := deliver("one@example.test"); got.Status != "sent" {
		t.Fatalf("first delivery = %+v", got)
	}
	gate.held = true
	if got := deliver("two@example.test"); got.Status != DeliveryStatusProviderHeld || got.ProviderHoldID != 42 {
		t.Fatalf("held delivery = %+v", got)
	}
	mx.mu.Lock()
	defer mx.mu.Unlock()
	if len(mx.received) != 1 || lookups != 1 {
		t.Fatalf("messages=%d lookups=%d, want one each", len(mx.received), lookups)
	}
}
