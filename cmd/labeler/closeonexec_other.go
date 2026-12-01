// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package main

// closeOnExec is a no-op off Unix, where there is no descriptor leak to
// prevent: Windows handle inheritance is opt-in per handle rather than
// inherit-by-default, and os/exec does not support ExtraFiles there, so an
// inherited descriptor cannot reach a child process and marking it would
// accomplish nothing.
//
// This call IS reached off Unix, despite socket activation being a Linux
// mechanism — systemdListeners gates only on LISTEN_PID/LISTEN_FDS and
// os.Getpid(), none of which are platform-specific, and activation_test.go
// sets those on every platform. Do not assume the loop is unreachable here.
//
// The real behavior is available if it is ever needed: syscall.CloseOnExec on
// Windows takes a syscall.Handle and calls SetHandleInformation(h,
// HANDLE_FLAG_INHERIT, 0). It is the differing signature, not a missing
// implementation, that requires this per-platform split.
func closeOnExec(int) {}
