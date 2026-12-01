// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admincontrol"
	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relay"
)

// Private authorities never bind a network port or invent a fallback socket.
// The host owns each socket's group and permissions through socket activation.
func applicationAuthorityToken(path string, listener net.Listener) (string, error) {
	if path == "" && listener == nil {
		return "", nil
	}
	if path == "" || listener == nil {
		return "", errors.New("application authority requires both credential and activated Unix socket")
	}
	if _, ok := listener.Addr().(*net.UnixAddr); !ok {
		return "", errors.New("application authority requires a Unix socket")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("application authority credential path must be absolute and clean")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read application authority credential: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if len(token) < 32 || len(token) > 4096 || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("application authority credential has invalid format")
	}
	return token, nil
}

// Build every authority before serving any of them, so partial configuration
// fails startup without exposing an incompletely registered API.
func startApplicationAuthorities(deps adminDeps, runtime *admincontrol.Runtime, listeners map[string]net.Listener) ([]*http.Server, error) {
	var servers []*http.Server
	var activated []net.Listener
	target := struct{ scope, fd, credential string }{"operator", fdNameOperatorControl, deps.cfg.OperatorControlTokenFile}
	{
		listener := listeners[target.fd]
		token, err := applicationAuthorityToken(target.credential, listener)
		if err != nil {
			return nil, fmt.Errorf("%s authority: %w", target.scope, err)
		}
		if token == "" {
			return nil, nil
		}
		codes := appcontrol.StoreErrors()
		api, err := appcontrol.NewServer(target.scope, token, codes)
		if err != nil {
			return nil, err
		}
		if err := api.RequireOperatorSessions(deps.sessionVerifier, deps.store); err != nil {
			return nil, err
		}
		store := &admincontrol.OperatorStore{Store: deps.store}
		if deps.queue != nil {
			store.WakeProvider = func(provider string) { deps.queue.WakeProvider(provider) }
		}
		if deps.metrics != nil {
			store.ProviderStateChanged = func(provider string, active bool) {
				value := float64(0)
				if active {
					value = 1
				}
				deps.metrics.ProviderHoldsActive.WithLabelValues(provider).Set(value)
			}
		}
		appcontrol.RegisterOperatorStore(api, store, nil)
		appcontrol.RegisterOperatorRuntime(api, runtime, nil)
		registerOperatorBounceReporting(api, newMemberBounceReporting(deps.store, deps.cfg.StateDir, deps.cfg.Features))
		servers = append(servers, &http.Server{
			Handler: api, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
			BaseContext: func(net.Listener) context.Context { return context.Background() },
		})
		activated = append(activated, listener)
	}
	for i, server := range servers {
		listener := activated[i]
		relay.GoSafe("application.authority", func() {
			if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("application authority stopped: %v", err)
			}
		})
	}
	return servers, nil
}
