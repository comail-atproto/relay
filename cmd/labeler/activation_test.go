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
		t.Setenv("LISTEN_FDNAMES", fdNameLabeler)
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
	// A real listening socket whose fd we hand to the reader as if systemd had
	// passed it. tcpLn.File() returns a dup, so the original listener and the
	// reader's listener share the underlying socket — accepting on either works.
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
	t.Setenv("LISTEN_FDNAMES", fdNameLabeler)

	ls := systemdListeners()
	got := ls[fdNameLabeler]
	if got == nil {
		t.Fatalf("listener %q not returned; got keys %v", fdNameLabeler, keysOf(ls))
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

	// LISTEN_* must be cleared so a child process can't re-inherit the fds.
	if os.Getenv("LISTEN_FDS") != "" || os.Getenv("LISTEN_PID") != "" {
		t.Errorf("LISTEN_* not cleared after read: PID=%q FDS=%q", os.Getenv("LISTEN_PID"), os.Getenv("LISTEN_FDS"))
	}
}

// A non-socket descriptor must not prevent other listeners from being read.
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
	t.Setenv("LISTEN_FDNAMES", fdNameLabeler)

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

	t.Run("labeler fd present -> nil", func(t *testing.T) {
		full := map[string]net.Listener{fdNameLabeler: stub()}
		if err := validateActivation(full); err != nil {
			t.Fatalf("want nil when the labeler surface is present, got %v", err)
		}
	})

	t.Run("half-configured (wrong name) -> loud error", func(t *testing.T) {
		// systemd defaulted the name to the unit name instead of "labeler".
		bad := map[string]net.Listener{"atmos-labeler.socket": stub()}
		err := validateActivation(bad)
		if err == nil {
			t.Fatal("want a loud error for a half-configured activation, got nil")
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
