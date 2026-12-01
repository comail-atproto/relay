// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"reflect"
	"testing"
)

func TestOwnedSenderDomainsFromEnv_NormalizesDeploymentAllowlist(t *testing.T) {
	t.Setenv("WARMUP_OWNED_DOMAINS", " Comail.AT,customer.example,operator.example.com,COMAIL.at,,cooperative.example.com ")
	want := []string{"comail.at", "customer.example", "operator.example.com", "cooperative.example.com"}
	if got := ownedSenderDomainsFromEnv(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ownedSenderDomainsFromEnv() = %#v, want %#v", got, want)
	}
}

func TestOwnedSenderDomainsFromEnv_EmptyFailsClosed(t *testing.T) {
	t.Setenv("WARMUP_OWNED_DOMAINS", "")
	got := ownedSenderDomainsFromEnv()
	if got == nil || len(got) != 0 {
		t.Fatalf("ownedSenderDomainsFromEnv() = %#v, want non-nil empty", got)
	}
}

func TestOwnedSenderDomainsFromEnv_UnsetFailsClosed(t *testing.T) {
	previous, configured := os.LookupEnv("WARMUP_OWNED_DOMAINS")
	if err := os.Unsetenv("WARMUP_OWNED_DOMAINS"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if configured {
			_ = os.Setenv("WARMUP_OWNED_DOMAINS", previous)
		} else {
			_ = os.Unsetenv("WARMUP_OWNED_DOMAINS")
		}
	})
	if got := ownedSenderDomainsFromEnv(); len(got) != 0 {
		t.Fatalf("ownedSenderDomainsFromEnv() = %#v, want no approved domains", got)
	}
}

func TestOwnedSenderDomainsFromEnv_CustomDeploymentDomain(t *testing.T) {
	t.Setenv("WARMUP_OWNED_DOMAINS", "customer.example")
	if got := ownedSenderDomainsFromEnv(); len(got) != 1 || got[0] != "customer.example" {
		t.Fatalf("custom deployment domains = %#v, want [customer.example]", got)
	}
}
