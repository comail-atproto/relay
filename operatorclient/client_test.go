// SPDX-License-Identifier: AGPL-3.0-or-later

package operatorclient

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newFakeAuthority(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "oc-auth-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socketPath := filepath.Join(dir, "authority.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/operator/", handler)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	t.Cleanup(func() { _ = listener.Close() })
	return socketPath
}

func TestClientRejectsInvalidConfiguration(t *testing.T) {
	token := strings.Repeat("t", 32)
	if _, err := NewClient("relative/path", "operator", token, time.Second, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("relative socket: %v", err)
	}
	if _, err := NewClient("/tmp/ok.sock", "operator", "short", time.Second, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short token: %v", err)
	}
	if _, err := NewClient("/tmp/ok.sock", "operator", token, 0, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero timeout: %v", err)
	}
	if _, err := NewClient("/tmp/ok.sock", "operator", token, time.Second, map[string]error{"bad code": errors.New("x")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid code name: %v", err)
	}
}

func TestClientErrorDecoding(t *testing.T) {
	token := strings.Repeat("t", 32)
	tests := []struct {
		name   string
		code   string
		status int
		want   error
	}{
		{"known sentinel", "ErrAliasExists", http.StatusConflict, ErrAliasExists},
		{"unknown code", "mystery", http.StatusConflict, ErrInternal},
		{"unknown auth code", "mystery", http.StatusForbidden, ErrInternal},
		{"transport conflict", "conflict", http.StatusConflict, ErrConflict},
		{"unauthorized", "unauthorized", http.StatusUnauthorized, ErrUnauthorized},
		{"record not found", "not-found", http.StatusNotFound, ErrNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := newFakeAuthority(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_ = json.NewEncoder(w).Encode(envelope{Error: tt.code})
			})
			client, err := NewClient(auth, "operator", token, time.Second, StoreErrors())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			err = client.Call(t.Context(), "ListWaitlist", struct{}{}, &struct{}{})
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestClientUnavailableOnGarbageAndTimeout(t *testing.T) {
	token := strings.Repeat("t", 32)
	t.Run("garbage body", func(t *testing.T) {
		auth := newFakeAuthority(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("not json"))
		})
		client, err := NewClient(auth, "operator", token, time.Second, StoreErrors())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		if err := client.Call(t.Context(), "ListWaitlist", struct{}{}, &struct{}{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		auth := newFakeAuthority(t, func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(200 * time.Millisecond)
		})
		client, err := NewClient(auth, "operator", token, 50*time.Millisecond, StoreErrors())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if err := client.Call(ctx, "ListWaitlist", struct{}{}, &struct{}{}); !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("closed socket", func(t *testing.T) {
		client, err := NewClient(filepath.Join(t.TempDir(), "missing.sock"), "operator", token, time.Second, StoreErrors())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		if err := client.Call(t.Context(), "ListWaitlist", struct{}{}, &struct{}{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestClientSendsOperatorSessionHeaders(t *testing.T) {
	token := strings.Repeat("t", 32)
	var gotTicket, gotAgent string
	auth := newFakeAuthority(t, func(w http.ResponseWriter, r *http.Request) {
		gotTicket = r.Header.Get("X-Comail-Operator-Ticket")
		gotAgent = r.Header.Get("X-Comail-Operator-User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{}}`))
	})
	client, err := NewClient(auth, "operator", token, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	ctx := WithOperatorSession(t.Context(), "ticket-value", "agent-value")
	if err := client.Call(ctx, "ListWaitlist", struct{}{}, &struct{}{}); err != nil {
		t.Fatal(err)
	}
	if gotTicket != "ticket-value" || gotAgent != "agent-value" {
		t.Fatalf("session headers missing: ticket=%q agent=%q", gotTicket, gotAgent)
	}
}

func TestRequireMethodsAgainstCapabilities(t *testing.T) {
	token := strings.Repeat("t", 32)
	auth := newFakeAuthority(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "Capabilities") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"version":1,"scope":"operator","methods":["ListWaitlist"]}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	client, err := NewClient(auth, "operator", token, time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if err := client.RequireMethods(t.Context(), "ListWaitlist"); err != nil {
		t.Fatalf("supported method rejected: %v", err)
	}
	if err := client.RequireMethods(t.Context(), "ListWaitlist", "Missing"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("missing method not reported: %v", err)
	}
}

func TestTypedClientRejectsMalformedResultArity(t *testing.T) {
	socket := newFakeAuthority(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"data":{"values":[]}}`)) })
	wire, err := NewClient(socket, "operator", strings.Repeat("t", 32), time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wire.Close)
	if _, err := NewOperatorClient(wire).Stats(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("malformed authority result: %v", err)
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	var calls atomic.Int32
	socket := newFakeAuthority(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Location", "/v1/operator/Stats")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = w.Write([]byte(`{"data":{}}`))
	})
	wire, err := NewClient(socket, "operator", strings.Repeat("t", 32), time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wire.Close)
	if err := wire.Call(t.Context(), "DeleteMember", struct{}{}, &struct{}{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("redirect: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("mutation replayed %d times", calls.Load())
	}
}

func TestClientEnforcesWireSizeLimits(t *testing.T) {
	socket := newFakeAuthority(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"message":"` + strings.Repeat("x", MaxResponseBytes) + `"}}`))
	})
	wire, err := NewClient(socket, "operator", strings.Repeat("t", 32), time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wire.Close)
	var reply struct {
		Message string `json:"message"`
	}
	if err := wire.Call(t.Context(), "Stats", struct{}{}, &reply); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("oversized valid response accepted: %v", err)
	}
	if err := wire.Call(t.Context(), "DeleteMember", struct{ DID string }{strings.Repeat("x", MaxRequestBytes)}, &reply); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized request accepted: %v", err)
	}
}

func TestClientCredentialLimit(t *testing.T) {
	wire, err := NewClient("/tmp/sdk-contract.sock", "operator", strings.Repeat("t", 4096), time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	wire.Close()
	if _, err := NewClient("/tmp/sdk-contract.sock", "operator", strings.Repeat("t", 4097), time.Second, StoreErrors()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized credential accepted: %v", err)
	}
}

func TestTypedClientRequiresWriteAcknowledgement(t *testing.T) {
	for _, body := range []string{`{"data":{}}`, `{"data":null}`, `{"data":{"values":null}}`} {
		t.Run(body, func(t *testing.T) {
			socket := newFakeAuthority(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
			wire, err := NewClient(socket, "operator", strings.Repeat("t", 32), time.Second, StoreErrors())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(wire.Close)
			if err := NewOperatorClient(wire).InsertWarmupSeed(t.Context(), "seed@example.test"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("missing write acknowledgement treated as success: %v", err)
			}
		})
	}
}

func TestClientBareHTTPFailures(t *testing.T) {
	tests := []struct {
		status int
		want   error
	}{
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrForbidden},
		{http.StatusBadGateway, ErrUnavailable},
		{http.StatusInternalServerError, ErrUnavailable},
	}
	for _, tc := range tests {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			var calls atomic.Int32
			socket := newFakeAuthority(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				http.Error(w, http.StatusText(tc.status), tc.status)
			})
			client, err := NewClient(socket, "operator", strings.Repeat("t", 32), time.Second, StoreErrors())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			var out struct{}
			err = client.Call(t.Context(), "DeleteMember", struct{}{}, &out)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if calls.Load() != 1 {
				t.Fatalf("mutation attempted %d times", calls.Load())
			}
		})
	}
}
