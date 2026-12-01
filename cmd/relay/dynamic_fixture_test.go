// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import "github.com/comail-atproto/comail-relay/pkg/featureflags"

const testDynamicFlag = "test_dynamic"

func init() {
	featureflags.Registry = append(featureflags.Registry, featureflags.Flag{Key: testDynamicFlag, EnvVar: featureflags.EnvPrefix + "TEST_DYNAMIC", Description: "Test dynamic flag", Dynamic: true, Binaries: []featureflags.Binary{featureflags.BinaryRelay, featureflags.BinaryWeb}})
}
