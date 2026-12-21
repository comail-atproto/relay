// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/identity/apidir"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/comail-relay/internal/jetstream"
	"github.com/comail-atproto/comail-relay/pkg/config"
	"github.com/comail-atproto/comail-relay/pkg/dns"
	"github.com/comail-atproto/comail-relay/pkg/domain"
	"github.com/gorilla/websocket"
)

const publicPLCURL = "https://plc.directory"

type labelerNetwork struct {
	plcURL    string
	plcClient *http.Client
	pdsClient *http.Client
	handles   domain.HandleResolver
	dns       dns.Resolver
	jetstream websocket.Dialer
	fixture   *privateFixtureIdentity
}

type fixtureTransport struct {
	base   *http.Transport
	origin string
}

func (t *fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.User != nil || r.URL.Scheme+"://"+r.URL.Host != t.origin || r.Host != "" && r.Host != r.URL.Host {
		return nil, errors.New("private fixture: refused outbound origin")
	}
	return t.base.RoundTrip(r)
}

// Indigo preserves transport errors but treats HTTP 410 as a generic PLC failure.
type fixturePLCLookupTransport struct {
	http.RoundTripper
}

func (t fixturePLCLookupTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := t.RoundTripper.RoundTrip(r)
	if err == nil && response.StatusCode == http.StatusGone {
		response.Body.Close()
		return nil, errFixtureTombstoned
	}
	return response, err
}

func isHTTPSOrigin(origin string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		u.Path == "" && u.RawQuery == "" && u.Fragment == "" && u.Port() == "" &&
		origin == "https://"+u.Host && strings.ToLower(u.Host) == u.Host
}

func newLabelerNetwork(cfg *config.Config) (*labelerNetwork, error) {
	network := &labelerNetwork{
		plcURL:    publicPLCURL,
		plcClient: &http.Client{Timeout: 30 * time.Second},
		pdsClient: newPDSClient(30 * time.Second),
		handles:   &plcHandleResolver{client: &http.Client{Timeout: 10 * time.Second}},
		dns:       net.DefaultResolver,
		jetstream: websocket.Dialer{HandshakeTimeout: 10 * time.Second},
	}
	fixture := cfg.PrivateFixture
	if fixture == nil {
		return network, nil
	}

	handleDomain, err := syntax.ParseHandle(fixture.HandleDomain)
	if err != nil || handleDomain.Normalize().String() != fixture.HandleDomain {
		return nil, errors.New("private fixture: invalid handle domain")
	}
	if !isHTTPSOrigin(fixture.PLCOrigin) || !isHTTPSOrigin(fixture.PDSOrigin) || fixture.PLCOrigin == fixture.PDSOrigin {
		return nil, errors.New("private fixture: expected distinct HTTPS origins without ports for PLC and PDS")
	}
	if !filepath.IsAbs(fixture.SocketPath) || filepath.Clean(fixture.SocketPath) != fixture.SocketPath {
		return nil, errors.New("private fixture: socket path must be absolute and clean")
	}
	if !filepath.IsAbs(fixture.CAFile) || filepath.Clean(fixture.CAFile) != fixture.CAFile {
		return nil, errors.New("private fixture: CA file path must be absolute and clean")
	}
	dnsAddress, err := netip.ParseAddrPort(fixture.DNSAddress)
	if err != nil || !dnsAddress.Addr().IsLoopback() || dnsAddress.Port() == 0 {
		return nil, errors.New("private fixture: DNS address must be an IP and port on loopback")
	}

	pem, err := os.ReadFile(fixture.CAFile)
	if err != nil {
		return nil, fmt.Errorf("private fixture: read CA file: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("private fixture: invalid CA file")
	}
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	dialFixture := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", fixture.SocketPath)
	}
	// Keep the same origin, socket and trust restrictions as private Accounts sign-in.
	transport := &http.Transport{TLSClientConfig: tlsConfig, DialContext: dialFixture}
	client := func(origin string) *http.Client {
		return &http.Client{
			Timeout:   30 * time.Second,
			Transport: &fixtureTransport{base: transport, origin: origin},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("private fixture: redirects are not allowed")
			},
		}
	}
	network.plcURL = fixture.PLCOrigin
	network.plcClient = client(fixture.PLCOrigin)
	network.pdsClient = client(fixture.PDSOrigin)
	plcLookup := *network.plcClient
	plcLookup.Transport = fixturePLCLookupTransport{plcLookup.Transport}
	network.fixture = &privateFixtureIdentity{
		plc:          identity.BaseDirectory{PLCURL: network.plcURL, HTTPClient: plcLookup},
		handles:      apidir.APIDirectory{Host: fixture.PDSOrigin, Client: network.pdsClient},
		pds:          fixture.PDSOrigin,
		handleDomain: fixture.HandleDomain,
	}
	network.handles = network.fixture
	network.dns = fixtureDNSResolver{&net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, fixture.DNSAddress)
		},
	}}
	network.jetstream.NetDialContext = dialFixture
	network.jetstream.TLSClientConfig = tlsConfig
	return network, nil
}

// Query the requested record once, without applying the host's DNS search suffixes.
type fixtureDNSResolver struct {
	dns.Resolver
}

func (r fixtureDNSResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return r.Resolver.LookupTXT(ctx, strings.TrimSuffix(name, ".")+".")
}

func (r fixtureDNSResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return r.Resolver.LookupMX(ctx, strings.TrimSuffix(name, ".")+".")
}

var (
	errOutsideFixture    = errors.New("identity outside the private fixture")
	errFixtureTombstoned = errors.New("identity tombstoned in the private fixture")
)

type privateFixtureIdentity struct {
	plc          identity.BaseDirectory
	handles      apidir.APIDirectory
	pds          string
	handleDomain string
}

func (f *privateFixtureIdentity) lookupDID(ctx context.Context, raw string) (*identity.Identity, error) {
	did, err := syntax.ParseDID(raw)
	if err != nil || did.Method() != "plc" {
		return nil, errOutsideFixture
	}
	doc, err := f.plc.ResolveDID(ctx, did)
	if err != nil {
		return nil, err
	}
	ident := identity.ParseIdentity(doc)
	if ident.PDSEndpoint() != f.pds {
		return nil, errOutsideFixture
	}
	return &ident, nil
}

func (f *privateFixtureIdentity) resolvePDS(ctx context.Context, did string) (string, error) {
	if _, err := f.lookupDID(ctx, did); err != nil {
		return "", err
	}
	return f.pds, nil
}

func (f *privateFixtureIdentity) handleAllowed(handle syntax.Handle, err error) bool {
	return err == nil && strings.HasSuffix(handle.String(), "."+f.handleDomain)
}

func (f *privateFixtureIdentity) ResolveHandle(ctx context.Context, did string) (string, error) {
	ident, err := f.lookupDID(ctx, did)
	if err != nil {
		return "", err
	}
	handle, err := ident.DeclaredHandle()
	if !f.handleAllowed(handle, err) {
		return "", domain.ErrProofAbsent
	}
	return handle.String(), nil
}

func (f *privateFixtureIdentity) VerifyHandle(ctx context.Context, handle, did string) error {
	parsed, err := syntax.ParseHandle(handle)
	if !f.handleAllowed(parsed, err) {
		return domain.ErrProofAbsent
	}
	resolved, err := f.handles.ResolveHandle(ctx, parsed)
	if err != nil {
		if errors.Is(err, identity.ErrHandleNotFound) {
			return domain.ErrProofAbsent
		}
		return err
	}
	if resolved.String() != did {
		return domain.ErrProofAbsent
	}
	return nil
}

func (f *privateFixtureIdentity) filterAttestations(ctx context.Context, next jetstream.Handler) jetstream.Handler {
	return func(att jetstream.ReceivedAttestation) error {
		if att.Operation != "delete" {
			if _, err := f.resolvePDS(ctx, att.DID); err != nil {
				if errors.Is(err, errOutsideFixture) || errors.Is(err, identity.ErrDIDNotFound) || errors.Is(err, errFixtureTombstoned) {
					return nil
				}
				return err
			}
		}
		return next(att)
	}
}
