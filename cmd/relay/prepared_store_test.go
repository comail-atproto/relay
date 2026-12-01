package main

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func preparedCommandStore(t testing.TB) (*relaystore.Store, error) {
	t.Helper()
	return relaystoretest.Open(t)
}
