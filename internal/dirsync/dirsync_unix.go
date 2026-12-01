//go:build !windows

package dirsync

import "os"

// Sync flushes dir, which must be an open directory, to stable storage.
func Sync(dir *os.File) error {
	return dir.Sync()
}
