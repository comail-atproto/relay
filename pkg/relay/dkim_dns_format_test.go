// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
)

func TestEquivalentDKIMFormattingDoesNotBlockSending(t *testing.T) {
	keys, err := GenerateDKIMKeys("review")
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]string{
		"reviewr._domainkey.example.com.": strings.ReplaceAll(keys.RSADNSRecord(), "; ", ";") + ";",
		"reviewe._domainkey.example.com.": strings.ReplaceAll(keys.EdDNSRecord(), "; ", ";") + ";",
	}
	signed, err := NewDKIMSigner(keys, "example.com").Sign(strings.NewReader("From: alice@example.com\r\nTo: bob@example.net\r\nSubject: Test\r\n\r\nTest\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	verifications, err := dkim.VerifyWithOptions(strings.NewReader(string(signed)), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) { return []string{records[strings.TrimSuffix(name, ".")+"."]}, nil }})
	if err != nil || len(verifications) != 2 {
		t.Fatalf("signature verification: %v %+v", err, verifications)
	}
	for _, v := range verifications {
		if v.Err != nil {
			t.Fatalf("fixture must be valid DKIM: %v", v.Err)
		}
	}
	serveTestDKIMRecords(t, records)
	got := CheckDKIMDNS(context.Background(), "example.com", keys)
	if !got.Healthy() {
		t.Fatalf("both signatures verify cryptographically but formatting blocks readiness: %+v", got)
	}
}

// serveTestDKIMRecords directs DNS lookups to local TXT records.
func serveTestDKIMRecords(t *testing.T, records map[string]string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			p := 12
			labels := []string{}
			for p < n && buf[p] != 0 {
				length := int(buf[p])
				p++
				if p+length >= n {
					return
				}
				labels = append(labels, string(buf[p:p+length]))
				p += length
			}
			end := p + 5
			if end > n {
				continue
			}
			value, ok := records[strings.Join(labels, ".")+"."]
			if !ok {
				continue
			}
			rdata := []byte{}
			for len(value) > 255 {
				rdata = append(rdata, 255)
				rdata = append(rdata, []byte(value[:255])...)
				value = value[255:]
			}
			rdata = append(rdata, byte(len(value)))
			rdata = append(rdata, []byte(value)...)
			raw := []byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
			raw = append(raw, buf[12:end]...)
			raw = append(raw, 0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60)
			raw = binary.BigEndian.AppendUint16(raw, uint16(len(rdata)))
			raw = append(raw, rdata...)
			conn.WriteTo(raw, addr)
		}
	}()
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", conn.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = old })
}
