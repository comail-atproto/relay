// SPDX-License-Identifier: AGPL-3.0-or-later
package relay

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
)

func TestSMTPPreservesMultipartBytesWhenFinalReplyIsLost(t *testing.T) {
	raw := []byte(strings.Join([]string{
		"From: alice@example.test",
		"To: bob@example.test",
		"Subject: attachment proof",
		"MIME-Version: 1.0",
		"Content-Type: multipart/mixed; boundary=mail-proof",
		"",
		"--mail-proof",
		"Content-Type: text/plain; charset=utf-8",
		"",
		".leading dot line",
		"--mail-proof",
		"Content-Type: application/octet-stream; name=fixture.bin",
		"Content-Disposition: attachment; filename=fixture.bin",
		"Content-Transfer-Encoding: base64",
		"",
		"AAECA/7/",
		"--mail-proof--",
		"",
	}, "\r\n"))
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	type transaction struct {
		body []byte
		data int
	}
	result := make(chan transaction, 1)
	go func() {
		defer serverConn.Close()
		reader := bufio.NewReader(serverConn)
		fmt.Fprint(serverConn, "220 synthetic ESMTP\r\n")
		var captured bytes.Buffer
		dataCount := 0
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				result <- transaction{body: captured.Bytes(), data: dataCount}
				return
			}
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "EHLO "):
				fmt.Fprint(serverConn, "250 synthetic\r\n")
			case strings.HasPrefix(line, "MAIL FROM:") || strings.HasPrefix(line, "RCPT TO:"):
				fmt.Fprint(serverConn, "250 ok\r\n")
			case line == "DATA":
				dataCount++
				fmt.Fprint(serverConn, "354 send message\r\n")
				for {
					bodyLine, readErr := reader.ReadString('\n')
					if readErr != nil {
						result <- transaction{body: captured.Bytes(), data: dataCount}
						return
					}
					if bodyLine == ".\r\n" {
						// The server committed the DATA body but lost its final reply.
						result <- transaction{body: captured.Bytes(), data: dataCount}
						return
					}
					if strings.HasPrefix(bodyLine, "..") {
						bodyLine = bodyLine[1:]
					}
					_, _ = captured.WriteString(bodyLine)
				}
			default:
				result <- transaction{body: captured.Bytes(), data: dataCount}
				return
			}
		}
	}()

	outcome := deliverPDSMessageWith(context.Background(), &QueueEntry{From: "alice@example.test", To: NewRecipientFromEmail("bob@example.test"), Data: raw}, "relay.example.test", func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "mx.example.test"}}, nil }, func(context.Context, string) (net.Conn, error) { return clientConn, nil }, nil)
	got := <-result
	if !bytes.Equal(got.body, raw) {
		t.Fatalf("SMTP DATA bytes differ from saved RFC 822 bytes:\n got %q\nwant %q", got.body, raw)
	}
	if got.data != 1 || outcome.Status != DeliveryStatusUncertain {
		t.Fatalf("DATA transactions=%d outcomes=%+v, want one ambiguous delivery", got.data, outcome)
	}
}
