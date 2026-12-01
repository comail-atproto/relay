package relaystoretest

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestOpenWithOptionsPreservesDeploymentBoundaryAndCopiesInput(t *testing.T) {
	domains := []string{" Operator.Example.Com "}
	store, err := OpenWithOptions(t, nil, relaystore.StoreOptions{OperatorWarmupDomains: domains})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	domains[0] = "customer.example"
	if got := store.WarmupSenderDomains(); !reflect.DeepEqual(got, []string{"operator.example.com"}) {
		t.Fatalf("warmup domains = %#v; fixture input must be copied and normalized", got)
	}
}

func TestNewReturnsIsolatedClones(t *testing.T) {
	t.Parallel()
	one := New(t)
	two := New(t)

	now := time.Now().UTC()
	if err := InsertMember(context.Background(), one, &relaystore.Member{
		DID:       "did:plc:fixture-isolation",
		Status:    relaystore.StatusActive,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("insert into first clone: %v", err)
	}

	members, err := two.ListMembers(context.Background())
	if err != nil {
		t.Fatalf("list second clone: %v", err)
	}
	if len(members) != 0 {
		t.Fatalf("second clone contains %d member(s), want zero", len(members))
	}
}
