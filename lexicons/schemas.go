// SPDX-License-Identifier: AGPL-3.0-or-later

// Package lexicons carries the versioned protocol schemas.
package lexicons

import "embed"

// Schemas contains the schemas shipped with this relay version.
//
//go:embed email/atmos/*.json
var Schemas embed.FS
