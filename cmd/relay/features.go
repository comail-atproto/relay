// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Relay names for shared feature-flag types and keys.

import "github.com/comail-atproto/comail-relay/pkg/featureflags"

// Features is the shared map type, preserving identical values without conversion.
type Features = featureflags.Features
