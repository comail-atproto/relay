// SPDX-License-Identifier: AGPL-3.0-or-later

// Package web embeds the styles used by Relay's public pages.
package web

import "embed"

//go:embed static/app.css static/branding/*
var StaticFiles embed.FS

//go:embed styles/public.css
var StyleFiles embed.FS
