package admin

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func preparedAdminStore(t testing.TB) *relaystore.Store {
	t.Helper()
	return relaystoretest.New(t)
}

func preparedAdminStoreWithPIIKey(t testing.TB, key relaystore.PIIKey) *relaystore.Store {
	t.Helper()
	return relaystoretest.NewWithPIIKey(t, key)
}
