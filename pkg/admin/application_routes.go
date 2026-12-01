// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import "net/http"

// RegisterApplicationRoutes installs application handlers during startup.
// Handlers receive the same token verifier as core endpoints and must call it
// before reading or changing protected state.
func (a *API) RegisterApplicationRoutes(register func(*http.ServeMux, func(http.ResponseWriter, *http.Request) bool)) {
	register(a.mux, a.requireAuth)
}
