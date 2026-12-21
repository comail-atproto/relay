// SPDX-License-Identifier: AGPL-3.0-or-later

package operatorclient

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestWarmupDomainMethodsAreOptional(t *testing.T) {
	runtime := reflect.TypeFor[OperatorRuntime]()
	for _, name := range []string{"ListMemberWarmupDomains", "SendWarmupForDomain"} {
		if _, ok := runtime.MethodByName(name); ok {
			t.Errorf("OperatorRuntime requires %s", name)
		}
	}
}

// The owning module starts the real authority and runs this probe. Standalone
// SDK tests stay independent of SQLite and the application implementation.
func TestAuthoritySocket(t *testing.T) {
	socket := os.Getenv("COMAIL_TEST_OPERATOR_SOCKET")
	if socket == "" {
		t.Skip("run by the authority's integration test")
	}
	wire, err := NewClient(socket, "operator", os.Getenv("COMAIL_TEST_OPERATOR_CREDENTIAL"), 5*time.Second, StoreErrors())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wire.Close)
	client, runtime := NewOperatorClient(wire), NewOperatorRuntimeClient(wire)
	ctx := WithOperatorSession(t.Context(), os.Getenv("COMAIL_TEST_OPERATOR_TICKET"), "sdk-browser")
	if err := client.CheckCompatibility(ctx); err != nil {
		t.Fatal(err)
	}
	if err := runtime.CheckCompatibility(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ListMemberWarmupDomains", "SendWarmupForDomain"} {
		if err := wire.RequireMethods(ctx, name); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("base runtime advertises %s: %v", name, err)
		}
	}
	if _, err := client.Stats(t.Context()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("service credential granted read: %v", err)
	}
	if _, err := runtime.GetFlagDefinitions(t.Context()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("service credential granted policy metadata: %v", err)
	}
	switch os.Getenv("COMAIL_TEST_OPERATOR_ROLE") {
	case "revoked":
		if _, err := client.Stats(ctx); !errors.Is(err, ErrForbidden) {
			t.Fatalf("revoked role granted read: %v", err)
		}
		if _, err := runtime.GetFlagDefinitions(ctx); !errors.Is(err, ErrForbidden) {
			t.Fatalf("revoked role granted policy metadata: %v", err)
		}
		return
	case "viewer":
		if _, err := client.Stats(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := runtime.GetFlagDefinitions(ctx); err != nil {
			t.Fatalf("viewer policy metadata read: %v", err)
		}
		if err := client.RecordOperatorAction(ctx, "spoofed", "bearer", "sdk.contract", "target", "contract"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("viewer audit write: %v", err)
		}
		return
	}
	if _, err := client.Stats(ctx); err != nil {
		t.Fatal(err)
	}
	hooks, err := client.ListWebhookEndpoints(ctx, "did:plc:member")
	if err != nil || len(hooks) != 1 || hooks[0].Secret != "" || hooks[0].URL != "https://example.test/hook" {
		t.Fatalf("webhook redaction failed: %+v %v", hooks, err)
	}
	if err := client.RecordOperatorAction(ctx, "spoofed", "bearer", "sdk.contract", "target", "contract"); err != nil {
		t.Fatal(err)
	}
	status, err := runtime.WarmupStatus(ctx)
	if err != nil || status.SeedCount != 3 || status.Interval != time.Minute {
		t.Fatalf("runtime wire result: %+v %v", status, err)
	}
	definitions, err := runtime.GetFlagDefinitions(ctx)
	if err != nil || len(definitions) != 1 || definitions[0].Key != "test_dynamic" || !definitions[0].Dynamic || len(definitions[0].Binaries) != 2 {
		t.Fatalf("metadata wire result: %+v %v", definitions, err)
	}
	state, err := runtime.GetFlagsState(ctx)
	if err != nil || len(state.Reports) != 1 || state.Reports[0].Report.Version != "contract" || state.Reports[0].Report.ReportedAt.IsZero() {
		t.Fatalf("policy report wire result: %+v %v", state, err)
	}
	if err := wire.Call(context.Background(), "NotRegistered", struct{}{}, &struct{}{}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unknown operation: %v", err)
	}
}
