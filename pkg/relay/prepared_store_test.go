package relay

import (
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func preparedRelayStore(t testing.TB) (*relaystore.Store, error) {
	t.Helper()
	return relaystoretest.OpenWithOptions(t, nil, relaystore.StoreOptions{
		OperatorWarmupDomains: []string{"operator.example.com", "cooperative.example.com", "comail.at"},
	})
}
