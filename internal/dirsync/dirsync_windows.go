//go:build windows

package dirsync

import "os"

// Sync reports success without doing anything: Windows has no supported
// directory-fsync primitive. See the package comment.
func Sync(*os.File) error {
	return nil
}
