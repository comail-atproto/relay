// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"context"
	"errors"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	didpkg "github.com/comail-atproto/comail-relay/pkg/did"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func (r *Runtime) GetInboxSendingPause(ctx context.Context, did string) (relaystore.InboxSendingPause, error) {
	if did != "" && !didpkg.Valid(did) {
		return relaystore.InboxSendingPause{}, appcontrol.ErrInvalid
	}
	if r.options.Store == nil {
		return relaystore.InboxSendingPause{}, appcontrol.ErrUnavailable
	}
	return r.options.Store.GetInboxSendingPause(ctx, did)
}

func (r *Runtime) SetInboxSendingPause(ctx context.Context, did string, paused bool, reason, actor string) (relaystore.InboxSendingPause, error) {
	if r.options.Store == nil {
		return relaystore.InboxSendingPause{}, appcontrol.ErrUnavailable
	}
	state, err := r.options.Store.SetInboxSendingPause(ctx, did, paused, reason, actor)
	if errors.Is(err, relaystore.ErrInvalidInboxSendingPause) {
		return relaystore.InboxSendingPause{}, appcontrol.ErrInvalid
	}
	return state, err
}
