// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bufio"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"
)

// DSNReport represents a parsed Delivery Status Notification (RFC 3464).
type DSNReport struct {
	// From the human-readable part (first MIME part)
	HumanReadable string

	// From the machine-readable part (message/delivery-status)
	Status            string // e.g. "5.1.1", "4.4.1"
	Action            string // e.g. "failed", "delayed"
	DiagCode          string // e.g. "smtp; 550 User unknown"
	RemoteMTA         string // e.g. "dns; mail.example.com"
	OriginalRecipient string
	OriginalMessageID string
	RecipientCount    int

	// Classification
	BounceType string // "hard", "soft", or "unknown"
}

// ParseDSN attempts to parse a DSN message from raw email data.
// Returns nil if the message is not a DSN or cannot be parsed.
func ParseDSN(data []byte) *DSNReport {
	r := textproto.NewReader(bufio.NewReader(strings.NewReader(string(data))))
	header, err := r.ReadMIMEHeader()
	if err != nil {
		return nil
	}

	contentType := header.Get("Content-Type")
	if contentType == "" {
		return nil
	}

	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil
	}

	// DSN messages have Content-Type: multipart/report; report-type=delivery-status
	if mediaType != "multipart/report" {
		return nil
	}
	if !strings.EqualFold(params["report-type"], "delivery-status") {
		return nil
	}

	boundary := params["boundary"]
	if boundary == "" {
		return nil
	}

	// Read the body after headers
	body := strings.NewReader(bodyAfterHeaders(string(data)))
	mr := multipart.NewReader(body, boundary)

	report := &DSNReport{}

	for partNum := 0; ; partNum++ {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}

		partType := part.Header.Get("Content-Type")
		partMedia, _, _ := mime.ParseMediaType(partType)

		switch {
		case partNum == 0 && strings.HasPrefix(partMedia, "text/"):
			// Human-readable explanation
			b, _ := io.ReadAll(io.LimitReader(part, 8192))
			report.HumanReadable = string(b)

		case partMedia == "message/delivery-status":
			parseDeliveryStatus(part, report)
		case partMedia == "message/rfc822" || partMedia == "text/rfc822-headers":
			headers, err := textproto.NewReader(bufio.NewReader(io.LimitReader(part, 16384))).ReadMIMEHeader()
			if err == nil || err == io.EOF {
				report.OriginalMessageID = headers.Get("Message-ID")
			}
		}
		part.Close()
	}

	// Classify bounce type
	report.BounceType = classifyBounce(report.Status, report.DiagCode)

	return report
}

// parseDeliveryStatus parses the message/delivery-status MIME part.
// The format is a sequence of header blocks separated by blank lines (RFC 3464 §2.1).
// The first block is per-message fields, subsequent blocks are per-recipient.
func parseDeliveryStatus(r io.Reader, report *DSNReport) {
	scanner := bufio.NewScanner(r)
	var currentBlock []string

	flushBlock := func() {
		if len(currentBlock) == 0 {
			return
		}
		for _, line := range currentBlock {
			key, value := parseField(line)
			switch strings.ToLower(key) {
			case "status":
				report.Status = value
			case "action":
				report.Action = strings.ToLower(value)
			case "diagnostic-code":
				report.DiagCode = value
			case "remote-mta":
				report.RemoteMTA = value
			case "original-recipient":
				report.OriginalRecipient = extractRecipientAddr(value)
			case "final-recipient":
				report.RecipientCount++
				if report.OriginalRecipient == "" {
					report.OriginalRecipient = extractRecipientAddr(value)
				}
			}
		}
		currentBlock = nil
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flushBlock()
			continue
		}
		currentBlock = append(currentBlock, line)
	}
	flushBlock()
}

// parseField splits a "Key: Value" field line.
func parseField(line string) (string, string) {
	idx := strings.Index(line, ":")
	if idx < 0 {
		return line, ""
	}
	return strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:])
}

// extractRecipientAddr extracts the email from "rfc822;user@example.com" format.
func extractRecipientAddr(value string) string {
	// Format is typically "rfc822;user@example.com" or "rfc822; user@example.com"
	if idx := strings.Index(value, ";"); idx >= 0 {
		return strings.TrimSpace(value[idx+1:])
	}
	return strings.TrimSpace(value)
}

// classifyBounce determines if a bounce is hard or soft based on the status code.
// RFC 3463 defines enhanced status codes: X.Y.Z where X is the class.
// 5.X.X = permanent failure (hard bounce)
// 4.X.X = temporary failure (soft bounce)
func classifyBounce(status, diagCode string) string {
	// Check status code first (most reliable)
	if strings.HasPrefix(status, "5.") {
		return "hard"
	}
	if strings.HasPrefix(status, "4.") {
		return "soft"
	}

	// Fall back to diagnostic code
	diag := strings.ToLower(diagCode)
	if strings.Contains(diag, "550") || strings.Contains(diag, "551") ||
		strings.Contains(diag, "552") || strings.Contains(diag, "553") ||
		strings.Contains(diag, "554") {
		return "hard"
	}
	if strings.Contains(diag, "421") || strings.Contains(diag, "450") ||
		strings.Contains(diag, "451") || strings.Contains(diag, "452") {
		return "soft"
	}

	return "unknown"
}

// bodyAfterHeaders returns the message body after the header section.
func bodyAfterHeaders(data string) string {
	// Find the blank line separating headers from body
	idx := strings.Index(data, "\r\n\r\n")
	if idx >= 0 {
		return data[idx+4:]
	}
	idx = strings.Index(data, "\n\n")
	if idx >= 0 {
		return data[idx+2:]
	}
	return data
}
