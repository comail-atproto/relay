// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

const testDynamicFlag = "test_dynamic"

func init() {
	Registry = append(Registry, Flag{Key: testDynamicFlag, EnvVar: EnvPrefix + "TEST_DYNAMIC", Description: "Test dynamic flag", Dynamic: true, Binaries: []Binary{BinaryRelay, BinaryWeb}})
}
