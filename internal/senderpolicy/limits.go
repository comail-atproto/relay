// SPDX-License-Identifier: AGPL-3.0-or-later

package senderpolicy

const (
	FounderHourlyLimit = 100
	FounderDailyLimit  = 1000
)

// AccountLimits applies durable founder grants without reducing operator limits.
// Billing plans and sender approval do not change these grants.
func AccountLimits(founding bool, hourly, daily int) (int, int) {
	if founding {
		hourly = max(hourly, FounderHourlyLimit)
		daily = max(daily, FounderDailyLimit)
	}
	return hourly, daily
}
