// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type downstreamRouteDirectory struct {
	path        string
	relayDomain string
	static      []DownstreamSMTPRoute
}

func (f downstreamRouteDirectory) lookup(domain string) (DownstreamSMTPRoute, bool, error) {
	if !validDownstreamName(domain) {
		return DownstreamSMTPRoute{}, false, nil
	}
	path := filepath.Join(f.path, fmt.Sprintf("%x.json", sha256.Sum256([]byte(domain))))
	entry, err := os.Lstat(path)
	if os.IsNotExist(err) {
		directory, directoryErr := os.Stat(f.path)
		if directoryErr != nil {
			return DownstreamSMTPRoute{}, false, directoryErr
		}
		if !directory.IsDir() {
			return DownstreamSMTPRoute{}, false, errors.New("invalid downstream routing directory")
		}
		return DownstreamSMTPRoute{}, false, nil
	}
	if err != nil {
		return DownstreamSMTPRoute{}, false, err
	}
	if !entry.Mode().IsRegular() {
		return DownstreamSMTPRoute{}, false, errors.New("downstream routing entry must be regular")
	}
	file, err := os.Open(path)
	if err != nil {
		return DownstreamSMTPRoute{}, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return DownstreamSMTPRoute{}, false, err
	}
	if !info.Mode().IsRegular() || info.Size() > 8192 {
		return DownstreamSMTPRoute{}, false, errors.New("invalid downstream routing entry")
	}
	decoder := json.NewDecoder(io.LimitReader(file, 8193))
	decoder.DisallowUnknownFields()
	var route DownstreamSMTPRoute
	if err := decoder.Decode(&route); err != nil {
		return DownstreamSMTPRoute{}, false, err
	}
	if route.Domain != domain {
		return DownstreamSMTPRoute{}, false, errors.New("downstream routing entry does not match its domain")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return DownstreamSMTPRoute{}, false, errors.New("trailing downstream routing data")
	}
	combined := append(append([]DownstreamSMTPRoute{}, f.static...), route)
	if err := ValidateDownstreamSMTPRoutes(combined, f.relayDomain); err != nil {
		return DownstreamSMTPRoute{}, false, err
	}
	return route, true, nil
}

// SetDownstreamSMTPRoutesDirectory reads one application-owned entry per domain.
// Each filename is the lowercase domain's SHA-256 plus .json. Writers replace
// entries atomically and retain them while paused, preserving recipient ownership.
// An invalid entry temporarily rejects that domain without changing other routes.
func (s *InboundServer) SetDownstreamSMTPRoutesDirectory(path string) error {
	if path == "" {
		return nil
	}
	if !filepath.IsAbs(path) {
		return errors.New("downstream routing directory must be absolute")
	}
	table := downstreamRouteDirectory{path: path, relayDomain: s.domain}
	for _, route := range s.downstreamRoutes {
		table.static = append(table.static, route)
	}
	s.downstreamRouteLookup = table.lookup
	return nil
}
