// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package main

import "syscall"

// closeOnExec marks an inherited socket-activation descriptor close-on-exec so
// it does not leak into any child process. Split into a per-platform file
// because syscall.CloseOnExec takes an int fd on Unix but a syscall.Handle on
// Windows, which broke the build off Unix.
func closeOnExec(fd int) { syscall.CloseOnExec(fd) }
