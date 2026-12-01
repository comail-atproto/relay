// SPDX-License-Identifier: AGPL-3.0-or-later

package frontenderrors

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/comail-atproto/comail-relay/pkg/errorpages"
)

func Ready(publicRoot, buildersRoot string) bool {
	for _, root := range []string{publicRoot, buildersRoot} {
		if root == "" {
			return false
		}
		if info, err := os.Stat(root); err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

// Wrap selects a released error page at request time. Console shells stay
// behind the caller's authoritative session and feature decision.
func Wrap(next http.Handler, publicRoot, buildersRoot string, consoleAllowed func(*http.Request) bool) http.Handler {
	public := errorpages.Wrap(next, publicRoot)
	builders := errorpages.WrapWithConsole(next, buildersRoot, consoleAllowed)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if consoleAllowed != nil && consoleAllowed(r) {
			// If a builders release lacks its dedicated shell, use the public
			// error page. A builders generic 404 must not replace it.
			statusShells := []string{"404", "500"}
			complete := true
			for _, status := range statusShells {
				if info, err := os.Stat(filepath.Join(buildersRoot, "account", "console", "error-shells", status, "index.html")); err != nil || info.IsDir() {
					complete = false
					break
				}
			}
			if complete {
				builders.ServeHTTP(w, r)
				return
			}
		}
		public.ServeHTTP(w, r)
	})
}
