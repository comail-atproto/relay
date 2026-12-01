// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"context"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// OperatorStore keeps queue wakeups and metrics beside the authority's writes.
// Losing an HTTP response after commit must not lose either effect.
type OperatorStore struct {
	*relaystore.Store
	WakeProvider         func(string)
	ProviderStateChanged func(string, bool)
}

var _ appcontrol.OperatorStore = (*OperatorStore)(nil)

func (s *OperatorStore) OpenProviderDeliveryHold(ctx context.Context, provider, reason, source string) (relaystore.ProviderDeliveryHold, bool, error) {
	hold, created, err := s.Store.OpenProviderDeliveryHold(ctx, provider, reason, source)
	if err == nil && s.ProviderStateChanged != nil {
		s.ProviderStateChanged(hold.Provider, hold.Active)
	}
	return hold, created, err
}

func (s *OperatorStore) GrantProviderDeliveryProbe(ctx context.Context, id int64) (bool, error) {
	hold, err := s.Store.GetProviderDeliveryHold(ctx, id)
	if err != nil {
		return false, err
	}
	granted, err := s.Store.GrantProviderDeliveryProbe(ctx, id)
	if err == nil && granted && s.WakeProvider != nil {
		s.WakeProvider(hold.Provider)
	}
	return granted, err
}

func (s *OperatorStore) ReleaseProviderDeliveryHold(ctx context.Context, id int64, actor, reason string) (bool, error) {
	hold, err := s.Store.GetProviderDeliveryHold(ctx, id)
	if err != nil {
		return false, err
	}
	released, err := s.Store.ReleaseProviderDeliveryHold(ctx, id, actor, reason)
	if err == nil && released {
		if s.ProviderStateChanged != nil {
			s.ProviderStateChanged(hold.Provider, false)
		}
		if s.WakeProvider != nil {
			s.WakeProvider(hold.Provider)
		}
	}
	return released, err
}
