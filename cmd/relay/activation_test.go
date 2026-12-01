// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net"
	"os"
	"strconv"
	"testing"
)

func TestSystemdListeners_FallbackPaths(t *testing.T) {
	t.Run("no LISTEN_FDS -> empty (dev/staging/non-activated boot)", func(t *testing.T) {
		t.Setenv("LISTEN_PID", "")
		t.Setenv("LISTEN_FDS", "")
		t.Setenv("LISTEN_FDNAMES", "")
		if ls := systemdListeners(); len(ls) != 0 {
			t.Fatalf("len = %d, want 0 (must fall back to self-bind)", len(ls))
		}
	})

	t.Run("LISTEN_PID names a different process -> empty (fds not ours)", func(t *testing.T) {
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()+1))
		t.Setenv("LISTEN_FDS", "1")
		t.Setenv("LISTEN_FDNAMES", "https")
		if ls := systemdListeners(); len(ls) != 0 {
			t.Fatalf("len = %d, want 0 (fds were addressed to another PID)", len(ls))
		}
	})

	t.Run("LISTEN_FDS=0 -> empty", func(t *testing.T) {
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		t.Setenv("LISTEN_FDS", "0")
		if ls := systemdListeners(); len(ls) != 0 {
			t.Fatalf("len=%d, want 0", len(ls))
		}
	})
}

func TestSystemdListeners_PassedFDBecomesListener(t *testing.T) {
	// TCPListener.File duplicates the socket; the returned listener
	// must accept on that same socket.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatalf("listener file: %v", err)
	}
	defer f.Close()

	orig := listenFDStart
	listenFDStart = int(f.Fd())
	defer func() { listenFDStart = orig }()

	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", fdNameHTTPS)

	ls := systemdListeners()
	got := ls[fdNameHTTPS]
	if got == nil {
		t.Fatalf("listener %q not returned; got keys %v", fdNameHTTPS, keysOf(ls))
	}
	defer got.Close()

	addr := ln.Addr().String()
	done := make(chan error, 1)
	go func() {
		c, aerr := got.Accept()
		if c != nil {
			c.Close()
		}
		done <- aerr
	}()
	dialed, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial inherited listener: %v", err)
	}
	defer dialed.Close()
	if aerr := <-done; aerr != nil {
		t.Fatalf("inherited listener Accept: %v", aerr)
	}

	// Clear activation state before any child can inherit it.
	if os.Getenv("LISTEN_FDS") != "" || os.Getenv("LISTEN_PID") != "" {
		t.Errorf("LISTEN_* not cleared after read: PID=%q FDS=%q", os.Getenv("LISTEN_PID"), os.Getenv("LISTEN_FDS"))
	}
}

func TestSystemdListeners_SkipsNonSocketFD(t *testing.T) {
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer rd.Close()
	defer wr.Close()

	orig := listenFDStart
	listenFDStart = int(rd.Fd())
	defer func() { listenFDStart = orig }()

	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", fdNameInbound)

	ls := systemdListeners()
	if len(ls) != 0 {
		t.Fatalf("a non-socket fd must be skipped; got %v", keysOf(ls))
	}
}

func TestValidateActivation(t *testing.T) {
	stub := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}

	t.Run("empty (not activated) -> nil", func(t *testing.T) {
		if err := validateActivation(map[string]net.Listener{}); err != nil {
			t.Fatalf("want nil for non-activated host, got %v", err)
		}
	})

	t.Run("all three present -> nil", func(t *testing.T) {
		full := map[string]net.Listener{fdNameSubmission: stub(), fdNameInbound: stub(), fdNameHTTPS: stub()}
		if err := validateActivation(full); err != nil {
			t.Fatalf("want nil when all surfaces present, got %v", err)
		}
	})

	t.Run("private authorities without public sockets -> nil", func(t *testing.T) {
		private := map[string]net.Listener{fdNameOperatorControl: stub()}
		if err := validateActivation(private); err != nil {
			t.Fatalf("staging only activates private authorities: %v", err)
		}
	})

	t.Run("private authorities do not excuse missing public sockets", func(t *testing.T) {
		partial := map[string]net.Listener{fdNameOperatorControl: stub(), fdNameHTTPS: stub()}
		if err := validateActivation(partial); err == nil {
			t.Fatal("a partially activated public surface must still fail")
		}
	})

	t.Run("half-configured (wrong names) -> loud error", func(t *testing.T) {
		bad := map[string]net.Listener{"relay-https.socket": stub()}
		err := validateActivation(bad)
		if err == nil {
			t.Fatal("want a loud error for a half-configured activation, got nil")
		}
	})

	t.Run("missing one surface -> error names it", func(t *testing.T) {
		partial := map[string]net.Listener{fdNameSubmission: stub(), fdNameHTTPS: stub()}
		if err := validateActivation(partial); err == nil {
			t.Fatal("want an error when a surface is missing, got nil")
		}
	})
}

func keysOf(m map[string]net.Listener) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestLoopbackPublicBackendPreservesSMTPActivationWithoutHTTPS(t *testing.T) {
	cfg := &RelayConfig{PublicHTTPAddr: "127.0.0.1:8090", Environment: EnvironmentProduction}
	activated := map[string]net.Listener{fdNameSubmission: &net.TCPListener{}, fdNameInbound: &net.TCPListener{}}
	if err := validateActivationForConfig(activated, cfg); err != nil {
		t.Fatal(err)
	}
	activated[fdNameHTTPS] = &net.TCPListener{}
	if err := validateActivationForConfig(activated, cfg); err == nil {
		t.Fatal("old inherited HTTPS listener accepted behind independent ingress")
	}
	delete(activated, fdNameHTTPS)
	delete(activated, fdNameInbound)
	if err := validateActivationForConfig(activated, cfg); err == nil {
		t.Fatal("incomplete SMTP activation accepted")
	}
}
