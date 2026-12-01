// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestApplicationAuthorityRequiresBothUnixSocketAndCredential(t *testing.T) {
	if token, err := applicationAuthorityToken("", nil); err != nil || token != "" {
		t.Fatalf("disabled authority=%q %v", token, err)
	}
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("a-scoped-service-token-0123456789abcdef"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := applicationAuthorityToken(file, nil); err == nil {
		t.Fatal("credential without protected listener accepted")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if _, err := applicationAuthorityToken(file, listener); err == nil {
		t.Fatal("network listener accepted for private authority")
	}
	dir, err := os.MkdirTemp("/tmp", "app-authority-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	unix, err := net.Listen("unix", filepath.Join(dir, "api.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close()
	if _, err := applicationAuthorityToken("", unix); err == nil {
		t.Fatal("listener without credential accepted")
	}
	if token, err := applicationAuthorityToken(file, unix); err != nil || token == "" {
		t.Fatalf("scoped authority rejected: %v", err)
	}
}
