// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"net"
)

func lookupDeliveryMX(ctx context.Context, domain string) ([]*net.MX, error) {
	return lookupDeliveryMXWith(ctx, domain, net.DefaultResolver.LookupMX, net.DefaultResolver.LookupIPAddr)
}

func lookupDeliveryMXWith(ctx context.Context, domain string,
	lookupMX func(context.Context, string) ([]*net.MX, error),
	lookupHost func(context.Context, string) ([]net.IPAddr, error),
) ([]*net.MX, error) {
	mx, err := lookupMX(ctx, domain)
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound || dnsErr.IsTimeout || dnsErr.IsTemporary {
		return mx, err
	}
	// Go reports both NXDOMAIN and MX NODATA as IsNotFound. An existing
	// address record permits RFC 5321's implicit MX; dial-time SSRF checks
	// still apply. Missing hosts and resolver outages remain lookup failures.
	addresses, hostErr := lookupHost(ctx, domain)
	if hostErr != nil {
		return nil, hostErr
	}
	if len(addresses) == 0 {
		return nil, err
	}
	return nil, nil
}
