// SPDX-License-Identifier: AGPL-3.0-or-later
package buildinfo

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebSourceProofDoesNotUseRuntimeCommitOverride(t *testing.T) {
	source, nar, commit := SourceCommit, SourceNAR, Commit
	defer func() { SourceCommit, SourceNAR, Commit = source, nar, commit }()
	SourceCommit = strings.Repeat("a", 40)
	SourceNAR = "sha256-2oW26ackMcTGrPXtZf05RErSlMp0Zl3KB+2bTFrbSBw="
	t.Setenv("COMAIL_COMMIT", strings.Repeat("b", 40))
	loadEnvironment()
	if Commit != strings.Repeat("b", 40) {
		t.Fatal("runtime override fixture was not applied")
	}
	response := httptest.NewRecorder()
	Handler("web")(response, httptest.NewRequest("GET", "/version", nil))
	var report map[string]any
	if json.Unmarshal(response.Body.Bytes(), &report) != nil || report["source_commit"] != SourceCommit || report["source_nar"] != SourceNAR {
		t.Fatal("Web source proof is missing or replaced by runtime deployment metadata")
	}
}
