// SPDX-License-Identifier: AGPL-3.0-or-later

package buildinfo

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"time"
)

// receiptPath is atomically replaced by Comin only after the selected Git
// generation is live and the host health gate passes. It is read at request
// time because Comin invokes its callback after service activation; a process
// environment cannot observe a later deployment without another restart.
var receiptPath = "/var/lib/comail-buildinfo/receipt.json"

var releaseIdentityPattern = regexp.MustCompile(`^([0-9a-f]{40}-[0-9a-f]{16}|v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))$`)

// App release identity is captured when the process starts. A later host
// configuration receipt must not relabel a still-running application binary.
var appReleaseIdentity = releaseIdentityFromEnvironment()

func releaseIdentityFromEnvironment() string {
	identity := strings.TrimSpace(os.Getenv("COMAIL_RELEASE_IDENTITY"))
	if !releaseIdentityPattern.MatchString(identity) {
		return ""
	}
	return identity
}

type deploymentReceipt struct {
	Commit     string `json:"commit"`
	DeployedAt string `json:"deployed_at"`
}

func readReceipt() (deploymentReceipt, bool) {
	body, err := os.ReadFile(receiptPath)
	if err != nil {
		return deploymentReceipt{}, false
	}
	var receipt deploymentReceipt
	if err := json.Unmarshal(body, &receipt); err != nil {
		return deploymentReceipt{}, false
	}
	receipt.Commit = strings.ToLower(strings.TrimSpace(receipt.Commit))
	decoded, err := hex.DecodeString(receipt.Commit)
	if err != nil || len(decoded) != 20 {
		return deploymentReceipt{}, false
	}
	receipt.DeployedAt = strings.TrimSpace(receipt.DeployedAt)
	return receipt, true
}

// EffectiveIdentity returns the commit and deployment timestamp from one
// receipt read, so an atomic receipt replacement cannot produce a response
// that combines a commit from one deployment with a timestamp from another.
func EffectiveIdentity() (commit, buildDate string) {
	if appReleaseIdentity != "" {
		commit := strings.TrimSpace(Commit)
		if sha, _, legacy := strings.Cut(appReleaseIdentity, "-"); legacy {
			commit = sha
		}
		return commit, strings.TrimSpace(BuildDate)
	}
	if receipt, ok := readReceipt(); ok {
		buildDate = strings.TrimSpace(BuildDate)
		if receipt.DeployedAt != "" {
			if _, err := time.Parse(time.RFC3339, receipt.DeployedAt); err == nil {
				buildDate = receipt.DeployedAt
			}
		}
		return receipt.Commit, buildDate
	}
	return strings.TrimSpace(Commit), strings.TrimSpace(BuildDate)
}

// EffectiveCommit prefers the live, exact Comin receipt. Commit remains a
// fallback for legacy hosts and development builds.
func EffectiveCommit() string {
	commit, _ := EffectiveIdentity()
	return commit
}
