// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

// listenFDStart is SD_LISTEN_FDS_START. Tests replace it with a controlled FD.
var listenFDStart = 3

// These names must match systemd FileDescriptorName= values.
const (
	fdNameOperatorControl = "operator-control"
	fdNameSubmission      = "submission"
	fdNameInbound         = "inbound"
	fdNameHTTPS           = "https"
)

// systemdListeners claims named sockets only when LISTEN_PID matches this
// process. Call it once early in startup; it clears activation environment
// variables and marks inherited descriptors close-on-exec so children
// cannot reclaim them. An empty result permits ordinary listener binding.
func systemdListeners() map[string]net.Listener {
	defer func() {
		os.Unsetenv("LISTEN_PID")
		os.Unsetenv("LISTEN_FDS")
		os.Unsetenv("LISTEN_FDNAMES")
	}()

	if pid, err := strconv.Atoi(os.Getenv("LISTEN_PID")); err != nil || pid != os.Getpid() {
		return map[string]net.Listener{}
	}
	n, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || n <= 0 {
		return map[string]net.Listener{}
	}
	names := strings.Split(os.Getenv("LISTEN_FDNAMES"), ":")

	listeners := make(map[string]net.Listener, n)
	for i := 0; i < n; i++ {
		fd := listenFDStart + i
		closeOnExec(fd)

		name := strconv.Itoa(fd)
		if i < len(names) && names[i] != "" {
			name = names[i]
		}

		f := os.NewFile(uintptr(fd), "systemd:"+name)
		if f == nil {
			// Skip unusable descriptors; startup validation rejects a missing
			// required socket.
			log.Printf("socket_activation: fd %d (%q) is not a valid file, skipping", fd, name)
			continue
		}
		l, lerr := net.FileListener(f)
		// FileListener duplicates the descriptor, so close the original
		// without closing the returned listener.
		f.Close()
		if lerr != nil {
			log.Printf("socket_activation: fd %d (%q) is not a listening socket: %v, skipping", fd, name, lerr)
			continue
		}
		listeners[name] = l
	}
	return listeners
}

// The public socket group requires submission, inbound, and direct HTTPS.
// The loopback HTTP backend uses the two SMTP sockets instead.
var expectedFDNames = []string{fdNameSubmission, fdNameInbound, fdNameHTTPS}

func validateActivationForConfig(activated map[string]net.Listener, cfg *RelayConfig) error {
	if cfg != nil && cfg.PublicAddr == "" && cfg.usesPublicHTTPBackend() {
		if activated[fdNameHTTPS] != nil {
			return fmt.Errorf("loopback public backend rejects inherited HTTPS listener")
		}
		return validateActivationWithNames(activated, []string{fdNameSubmission, fdNameInbound})
	}
	return validateActivation(activated)
}

// validateActivation rejects incomplete public socket groups before a
// fallback bind can collide with a socket still held by systemd. Empty
// activation and operator-control-only activation remain valid.
func validateActivation(activated map[string]net.Listener) error {
	return validateActivationWithNames(activated, expectedFDNames)
}

func validateActivationWithNames(activated map[string]net.Listener, expected []string) error {
	if len(activated) == 0 {
		return nil
	}
	privateOnly := true
	for name := range activated {
		if name != fdNameOperatorControl {
			privateOnly = false
			break
		}
	}
	if privateOnly {
		// The authority startup validates the private socket type and credential.
		return nil
	}
	var missing []string
	for _, name := range expected {
		if activated[name] == nil {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	have := make([]string, 0, len(activated))
	for k := range activated {
		have = append(have, k)
	}
	sort.Strings(have)
	return fmt.Errorf("socket activation is half-configured: inherited %v but missing %v — set FileDescriptorName= on the .socket units to exactly %v", have, missing, expected)
}
