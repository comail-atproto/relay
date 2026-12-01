// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var testToken = strings.Repeat("a", 32)

type request struct {
	Value string `json:"value"`
}
type response struct {
	Value string `json:"value"`
}

func serveUnix(t *testing.T, h http.Handler) string {
	t.Helper()
	// macOS limits Unix socket paths to 104 bytes.
	dir, err := os.MkdirTemp("/tmp", "comail-control-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return socket
}

func TestScopedUnixRoundTrip(t *testing.T) {
	server, err := NewServer("inbox", testToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	Register(server, "echo", func(ctx context.Context, in request) (response, error) {
		return response(in), nil
	})
	socket := serveUnix(t, server)
	client, err := NewClient(socket, "inbox", testToken, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var got response
	if err := client.Call(context.Background(), "echo", request{"hello"}, &got); err != nil || got.Value != "hello" {
		t.Fatalf("response=%+v err=%v", got, err)
	}
	for _, tc := range []struct{ scope, token string }{{"operator", testToken}, {"inbox", strings.Repeat("x", 32)}} {
		wrong, err := NewClient(socket, tc.scope, tc.token, time.Second, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = wrong.Call(context.Background(), "echo", request{}, &got)
		wrong.Close()
		if !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("wrong scope/token: %v", err)
		}
	}
	if err := client.Call(context.Background(), "not-registered", request{}, &got); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unknown operation: %v", err)
	}
}

func TestRejectsMalformedRequestsBeforeMutation(t *testing.T) {
	server, _ := NewServer("inbox", testToken, nil)
	var calls int
	Register(server, "change", func(ctx context.Context, in request) (response, error) { calls++; return response{}, nil })
	for _, body := range []string{`{`, `{"value":"one"} {"value":"two"}`, `{"unknown":true}`, `null`, strings.Repeat("x", MaxRequestBytes+1)} {
		req := httptest.NewRequest(http.MethodPost, "/v1/inbox/change", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+testToken)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest && w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("malformed status=%d", w.Code)
		}
	}
	if calls != 0 {
		t.Fatalf("mutations=%d", calls)
	}
}

func TestErrorCodesPreserveIdentityWithoutPrivateDetails(t *testing.T) {
	conflict := errors.New("mailbox conflict")
	codes := map[string]error{"mailbox-conflict": conflict}
	server, _ := NewServer("inbox", testToken, codes)
	Register(server, "conflict", func(context.Context, request) (response, error) {
		return response{}, fmt.Errorf("private database path: %w", conflict)
	})
	Register(server, "failure", func(context.Context, request) (response, error) {
		return response{}, errors.New("secret provider token")
	})
	client, err := NewClient(serveUnix(t, server), "inbox", testToken, time.Second, codes)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var got response
	if err := client.Call(context.Background(), "conflict", request{}, &got); !errors.Is(err, conflict) || strings.Contains(err.Error(), "private") {
		t.Fatalf("conflict=%v", err)
	}
	if err := client.Call(context.Background(), "failure", request{}, &got); !errors.Is(err, ErrInternal) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("failure=%v", err)
	}
}

func TestMutationIsNeverRetriedAfterLostResponse(t *testing.T) {
	var calls atomic.Int32
	socket := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		calls.Add(1)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = connection.Close()
		}
	}))
	client, err := NewClient(socket, "inbox", testToken, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var got response
	err = client.Call(context.Background(), "reserve", request{}, &got)
	if !errors.Is(err, ErrUnavailable) || calls.Load() != 1 {
		t.Fatalf("err=%v attempts=%d", err, calls.Load())
	}
}

func TestCancellationReachesAuthority(t *testing.T) {
	entered, cancelled := make(chan struct{}), make(chan struct{})
	server, _ := NewServer("inbox", testToken, nil)
	Register(server, "wait", func(ctx context.Context, _ request) (response, error) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		return response{}, ctx.Err()
	})
	client, err := NewClient(serveUnix(t, server), "inbox", testToken, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { var got response; done <- client.Call(ctx, "wait", request{}, &got) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("handler not called")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel=%v", err)
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("authority kept running")
	}
}

func TestClientRejectsNetworkEndpointsAndMissingCredentials(t *testing.T) {
	for _, tc := range []struct{ socket, scope, token string }{
		{"https://example.test/api", "inbox", testToken}, {"relative.sock", "inbox", testToken},
		{"/tmp/api.sock", "inbox", ""}, {"/tmp/api.sock", "../operator", testToken},
	} {
		if _, err := NewClient(tc.socket, tc.scope, tc.token, time.Second, nil); err == nil {
			t.Fatalf("accepted %+v", tc)
		}
	}
}

func TestCompatibilityProbeRejectsMissingAuthorityOperations(t *testing.T) {
	server, _ := NewServer("inbox", testToken, nil)
	Register(server, "existing", func(context.Context, request) (response, error) { return response{}, nil })
	client, err := NewClient(serveUnix(t, server), "inbox", testToken, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.RequireMethods(context.Background(), "existing"); err != nil {
		t.Fatal(err)
	}
	if err := client.RequireMethods(context.Background(), "missing"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unsupported authority passed readiness: %v", err)
	}
}
