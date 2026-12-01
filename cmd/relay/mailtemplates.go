// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// loadRelayMailTemplates resolves the operator's template directory
// and branding. It returns nil when neither a directory nor any brand
// override is configured (the OpMailer keeps its embedded default
// set), and an error when a configured directory or brand is invalid
// so startup fails closed. The StateDir default is probed once; a
// missing directory is not an error.
func loadRelayMailTemplates(cfg *RelayConfig) (*relay.MailTemplateSet, error) {
	dir := cfg.MailTemplateDir
	if dir == "" {
		candidate := filepath.Join(cfg.StateDir, "mail-templates")
		if _, err := os.Stat(candidate); err == nil {
			dir = candidate
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("mail template directory: %w", err)
		}
	}
	brandConfigured := cfg.BrandSupportEmail != "" || cfg.BrandRelayDomain != "" || cfg.BrandName != "" || cfg.BrandHomeURL != "" || cfg.BrandDocsURL != "" ||
		cfg.BrandAccountURL != "" || cfg.BrandLogoURL != "" || len(cfg.BrandPalette) > 0
	if dir == "" && !brandConfigured {
		return nil, nil
	}
	set, err := relay.LoadMailTemplates(dir)
	if err != nil {
		return nil, err
	}
	if brandConfigured {
		brand, err := set.Brand().WithOverrides(relay.MailBrandOverrides{
			Name:         cfg.BrandName,
			SupportEmail: cfg.BrandSupportEmail,
			RelayDomain:  cfg.BrandRelayDomain,
			HomeURL:      cfg.BrandHomeURL,
			DocsURL:      cfg.BrandDocsURL,
			AccountURL:   cfg.BrandAccountURL,
			LogoURL:      cfg.BrandLogoURL,
			Palette:      cfg.BrandPalette,
		})
		if err != nil {
			return nil, err
		}
		set, err = set.WithBrand(brand)
		if err != nil {
			return nil, err
		}
	}

	return set, nil
}
