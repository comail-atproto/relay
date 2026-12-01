// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// systemd can pass the labeler's XRPC listening socket to atmos-labeler.service
// through LISTEN_FDS and FileDescriptorName. The socket survives service
// restarts, allowing connections to queue until the new process accepts them.
// Without socket activation, the labeler listens on cfg.ListenAddr.

import (
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
)

// listenFDStart is SD_LISTEN_FDS_START from sd_listen_fds(3).
// Tests change it to use a descriptor they control.
var listenFDStart = 3

// fdNameLabeler must match FileDescriptorName= in atmos-labeler.socket.
// validateActivation rejects a missing name before the labeler starts serving.
const fdNameLabeler = "labeler"

// systemdListeners returns the socket-activated listeners systemd passed to
// this process, keyed by their FileDescriptorName (from LISTEN_FDNAMES), or an
// empty map when LISTEN_FDS is unset or addressed to a different PID.
//
// Call once, early in startup: it clears LISTEN_* so child processes cannot
// reclaim the inherited descriptors.
func systemdListeners() map[string]net.Listener {
	defer func() {
		os.Unsetenv("LISTEN_PID")
		os.Unsetenv("LISTEN_FDS")
		os.Unsetenv("LISTEN_FDNAMES")
	}()

	// The passed fds are ours only if LISTEN_PID names THIS process; otherwise
	// they were meant for a parent and we must not touch them.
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
		// Don't leak the inherited fd into any child we exec.
		closeOnExec(fd)

		name := strconv.Itoa(fd)
		if i < len(names) && names[i] != "" {
			name = names[i]
		}

		f := os.NewFile(uintptr(fd), "systemd:"+name)
		if f == nil {
			// Skip a bad fd rather than failing the whole read — one
			// misconfigured fd must not take down the surface.
			log.Printf("socket_activation: fd %d (%q) is not a valid file, skipping", fd, name)
			continue
		}
		l, lerr := net.FileListener(f)
		// net.FileListener dups the fd; closing f does not affect the returned
		// listener (per net.FileListener docs), and avoids leaking fd 3+i.
		f.Close()
		if lerr != nil {
			log.Printf("socket_activation: fd %d (%q) is not a listening socket: %v, skipping", fd, name, lerr)
			continue
		}
		listeners[name] = l
	}
	return listeners
}

// expectedFDNames are the FileDescriptorNames the labeler wires a
// socket-activated listener onto; validateActivation requires all of them when
// activation is in play. The labeler has a single surface, so this is one name.
var expectedFDNames = []string{fdNameLabeler}

// validateActivation rejects missing named sockets before startup can fall back
// to binding a port systemd already owns. An empty map allows self-binding on
// hosts without socket activation.
func validateActivation(activated map[string]net.Listener) error {
	if len(activated) == 0 {
		return nil
	}
	var missing []string
	for _, name := range expectedFDNames {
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
	return fmt.Errorf("socket activation is half-configured: inherited %v but missing %v — set FileDescriptorName= on the .socket unit to exactly %v", have, missing, expectedFDNames)
}
