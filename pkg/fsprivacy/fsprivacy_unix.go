//go:build !windows

package fsprivacy

import "io/fs"

// Private reports whether mode withholds every permission bit in forbidden.
//
// forbidden is a permission mask such as 0o077 (deny group and other) or
// 0o177 (also deny owner execute). Only the permission bits of mode are
// consulted; type bits are ignored, so callers must test file type separately.
func Private(mode fs.FileMode, forbidden fs.FileMode) bool {
	return mode.Perm()&forbidden.Perm() == 0
}

// ModeBitsObservable reports whether this platform exposes real POSIX
// permission bits, so a test may assert an exact mode such as 0600.
//
// Guard exact-mode assertions with it rather than weakening them: where the
// mode is synthesised there is nothing to observe, and a relaxed assertion
// would pass without checking anything.
const ModeBitsObservable = true
