// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Automatic founder eligibility requires an active member and a published
// attestation on at least one domain, strictly before the resolved cutoff.
// Historical backfills seed and correct older rows; later discretionary grants
// use the audited operator path.

import (
	"log"
	"os"
	"strings"
	"time"
)

// foundingMemberCutoffTime resolves ATMOS_FOUNDER_CUTOFF once at package load.
// The RFC3339 override changes the default boundary for this process.
var foundingMemberCutoffTime = resolveFoundingCutoff(os.Getenv("ATMOS_FOUNDER_CUTOFF"))

// resolveFoundingCutoff trims and parses the operator override, normalizing it
// to UTC. Empty or malformed overrides use FoundingMemberCutoff; malformed
// overrides are logged. An invalid compiled default panics.
func resolveFoundingCutoff(envVal string) time.Time {
	envVal = strings.TrimSpace(envVal)
	if envVal == "" {
		return mustParseCutoffTime(FoundingMemberCutoff)
	}
	t, err := time.Parse(time.RFC3339, envVal)
	if err != nil {
		log.Printf("relaystore.founder_cutoff: invalid ATMOS_FOUNDER_CUTOFF=%q (%v); using default %s", envVal, err, FoundingMemberCutoff)
		return mustParseCutoffTime(FoundingMemberCutoff)
	}
	log.Printf("relaystore.founder_cutoff=%s source=ATMOS_FOUNDER_CUTOFF", t.UTC().Format(time.RFC3339))
	return t.UTC()
}

// FoundingCutoff returns the cutoff resolved at process start. Runtime grants,
// the cutoff-extension migration, and startup logging share this value.
func FoundingCutoff() time.Time { return foundingMemberCutoffTime }

func mustParseCutoffTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic("relaystore: FoundingMemberCutoff is not RFC3339: " + s + ": " + err.Error())
	}
	return t.UTC()
}
