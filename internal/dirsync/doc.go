// Package dirsync flushes a directory entry to stable storage, so that a
// create, rename or unlink inside that directory survives a crash.
//
// Callers keep their own open/close of the directory and their own error
// wrapping; this package exists only to make the fsync itself conditional on
// the platform.
//
// # Why this package exists
//
// A directory fsync has no supported equivalent on Windows. FlushFileBuffers
// is documented for file and volume handles only, and it requires a handle
// opened with GENERIC_WRITE, which [os.Open] does not request — so the call
// fails with "Access is denied" on the directory handle Go gives you.
// golang/go#75541 asked for directory-sync support and was closed as not
// planned. [Sync] is therefore a no-op on Windows; do not try to implement one.
//
// The durability this buys is consequently absent on Windows. That is
// acceptable here because Windows is a development-only platform: production
// runs on NixOS (see infra/nixos) and every CI job runs on Linux.
package dirsync
