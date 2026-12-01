// SPDX-License-Identifier: AGPL-3.0-or-later

package appcontrol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

type sdkOperatorStore struct {
	*relaystore.Store
}

func (s *sdkOperatorStore) ListWebhookEndpoints(ctx context.Context, did string) ([]*relaystore.WebhookEndpoint, error) {
	return (&privateOperatorStore{}).ListWebhookEndpoints(ctx, did)
}

// Embed only the runtime interface for operations the probe does not call.
type sdkOperatorRuntime struct{ OperatorRuntime }

func (*sdkOperatorRuntime) WarmupStatus(context.Context) (WarmupRuntimeStatus, error) {
	return WarmupRuntimeStatus{SeedCount: 3, Interval: time.Minute}, nil
}
func (*sdkOperatorRuntime) GetFlagDefinitions(context.Context) ([]FlagDefinition, error) {
	return []FlagDefinition{{Key: "test_dynamic", EnvVar: "ATMOS_FEATURE_TEST_DYNAMIC", Description: "contract", Dynamic: true, Binaries: []string{"relay", "web"}}}, nil
}
func (*sdkOperatorRuntime) GetFlagsState(context.Context) (FlagsState, error) {
	return FlagsState{Reports: []FlagReport{{Report: featureflags.Report{Binary: featureflags.BinaryRelay, Version: "contract", ReportedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}}}}, nil
}

func TestOperatorSDKAgainstAuthority(t *testing.T) {
	module := filepath.Join("..", "..", "operatorclient")
	list := exec.CommandContext(t.Context(), "go", "list", "-mod=readonly", "-deps", "-test", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./...")
	list.Dir = module
	list.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off")
	dependencies, err := list.CombinedOutput()
	if err != nil {
		t.Fatalf("SDK dependency graph: %v\n%s", err, dependencies)
	}
	const prefix = "github.com/comail-atproto/comail-relay/operatorclient"
	for _, line := range strings.Split(string(dependencies), "\n") {
		dependency := strings.TrimSpace(line)
		if dependency == "" {
			continue
		}
		if dependency != prefix && dependency != prefix+".test" && !strings.HasPrefix(dependency, prefix+"/") && !strings.HasPrefix(dependency, prefix+" [") {
			t.Fatalf("SDK compiles an implementation dependency: %s", dependency)
		}
	}
	store, err := relaystoretest.OpenPath(t, filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	owned := &sdkOperatorStore{Store: store}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := sessions.NewEd25519Issuer(private, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sessions.NewEd25519Verifier(public)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer("operator", testToken, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	RegisterOperatorStore(server, owned, nil)
	RegisterOperatorRuntime(server, &sdkOperatorRuntime{}, nil)
	if err := server.RequireOperatorSessions(verifier, owned); err != nil {
		t.Fatal(err)
	}
	socket := serveUnix(t, server)
	const did = "did:plc:operator"
	ticket, err := issuer.Issue(did, "", "", "sdk-browser", sessions.FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"admin", "viewer", "revoked"} {
		if role == "revoked" {
			err = relaystoretest.RevokeOperatorRole(t.Context(), store, did, "contract")
		} else {
			err = relaystoretest.GrantOperatorRole(t.Context(), store, did, role, "contract")
		}
		if err != nil {
			t.Fatal(err)
		}
		probe := exec.CommandContext(t.Context(), "go", "test", "-count=1", "-race", "-mod=readonly", "-run", "^TestAuthoritySocket$", ".")
		probe.Dir = module
		probe.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "COMAIL_TEST_OPERATOR_SOCKET="+socket, "COMAIL_TEST_OPERATOR_CREDENTIAL="+testToken, "COMAIL_TEST_OPERATOR_TICKET="+ticket, "COMAIL_TEST_OPERATOR_ROLE="+role)
		output, err := probe.CombinedOutput()
		if err != nil {
			t.Fatalf("SDK authority probe (%s): %v\n%s", role, err, output)
		}
	}
	rows, _, err := store.ListOperatorActionsPage(t.Context(), relaystore.OperatorActionFilter{Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].Actor != did || rows[0].ActorSource != "atproto" {
		t.Fatalf("SDK actor attribution: %+v %v", rows, err)
	}
}
