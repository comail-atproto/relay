// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"database/sql/driver"
	"net/netip"
	"strings"

	"modernc.org/sqlite"
)

const dmarcCanonicalIPSQLFunction = "comail_canonical_ip_v1"

// Register one deterministic canonicalizer for every connection opened by
// modernc/sqlite. Aggregate queries use it so historical receiver-reported
// IPv6 spellings and IPv4-mapped addresses classify exactly like detail rows.
func init() {
	err := sqlite.RegisterDeterministicScalarFunction(
		dmarcCanonicalIPSQLFunction,
		1,
		func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			if len(args) != 1 {
				return "", nil
			}
			var raw string
			switch value := args[0].(type) {
			case string:
				raw = value
			case []byte:
				raw = string(value)
			default:
				return "", nil
			}
			return canonicalDMARCIP(raw), nil
		},
	)
	if err != nil {
		panic("register DMARC IP canonicalizer: " + err.Error())
	}
}

func canonicalDMARCIP(raw string) string {
	raw = strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	return addr.Unmap().String()
}
