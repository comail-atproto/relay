// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

const flagAuditHistoryLimit = 20

func readFlagAuditEntries(path string, limit int) ([]auditEntry, string) {
	if path == "" || limit <= 0 {
		return nil, ""
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ""
	}
	if err != nil {
		return nil, "Audit history could not be read: " + err.Error()
	}
	defer f.Close()

	entries := make([]auditEntry, 0, limit)
	malformed := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 128<<10)
	for scanner.Scan() {
		var entry auditEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			malformed++
			continue
		}
		if len(entries) == limit {
			copy(entries, entries[1:])
			entries[len(entries)-1] = entry
		} else {
			entries = append(entries, entry)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, "Audit history could not be read completely: " + err.Error()
	}

	for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
		entries[i], entries[j] = entries[j], entries[i]
	}
	if malformed > 0 {
		return entries, fmt.Sprintf("%d malformed audit record(s) were skipped", malformed)
	}
	return entries, ""
}
