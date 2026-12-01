// Package fsprivacy reports whether a file or directory is private to its
// owner, as judged by POSIX permission bits.
//
// Only the permission-bit predicate lives behind a build tag. Callers keep
// their portable checks — [io/fs.FileMode.IsRegular], symlink tests and
// [os.SameFile] — inline, because those behave identically everywhere.
//
// # Why this package exists
//
// Windows has no POSIX mode bits. Go synthesises them, always reporting 0666
// for files and 0777 for directories regardless of the actual ACL, so a
// mode-bit comparison on Windows is not a weaker check — it is a meaningless
// one, and it can never pass for a caller wanting 0600 or 0700.
//
// [Private] therefore accepts any mode on Windows, and [ModeBitsObservable] is
// false there. That is sound for this repository because Windows is a
// development-only platform: production runs on NixOS (see infra/nixos) and
// every CI job runs on Linux, so the real enforcement always happens where the
// mode bits are real. It is not a license to deploy on Windows — doing so
// would silently drop these checks.
package fsprivacy
