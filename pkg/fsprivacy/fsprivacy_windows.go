//go:build windows

package fsprivacy

import "io/fs"

// Private reports whether mode withholds every permission bit in forbidden.
//
// Windows synthesises permission bits rather than reporting an ACL, so there is
// nothing here to judge and this always reports true. See the package comment
// for why that is safe in this repository.
func Private(fs.FileMode, fs.FileMode) bool {
	return true
}

// ModeBitsObservable reports whether this platform exposes real POSIX
// permission bits, so a test may assert an exact mode such as 0600.
//
// Guard exact-mode assertions with it rather than weakening them: where the
// mode is synthesised there is nothing to observe, and a relaxed assertion
// would pass without checking anything.
const ModeBitsObservable = false
