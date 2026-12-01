// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// EffectiveDomainLimits composes an account's aggregate ceiling with an
// optional per-domain override. Zero means "inherit". The returned ceiling is
// then passed through the domain's warming and label-policy resolver. Warming
// may reduce it; policy may bypass age-based warming or apply another throttle,
// but neither path can exceed this configured account/domain ceiling. If
// corrupt legacy data makes the daily cap lower than the hourly cap, lower the
// hourly cap too rather than silently broadening either limit.
func EffectiveDomainLimits(accountHourly, accountDaily, overrideHourly, overrideDaily int) (hourly, daily int) {
	hourly, daily = accountHourly, accountDaily
	if overrideHourly > 0 && overrideHourly < hourly {
		hourly = overrideHourly
	}
	if overrideDaily > 0 && overrideDaily < daily {
		daily = overrideDaily
	}
	if daily < hourly {
		hourly = daily
	}
	return hourly, daily
}
