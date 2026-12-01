// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import "math"

// shannonEntropy returns the Shannon entropy (in bits) of a discrete
// probability distribution given by the relative counts in `counts`.
// Zero counts are skipped (0*log2(0) is defined as 0). An empty or
// all-zero input returns 0 — interpreted by callers as "no information,
// rule should not fire on this signal".
//
// Used by Sentinel rule evaluation:
//   - recipient_concentration: entropy of per-window recipient-domain
//     count distribution (low entropy = concentrated; high = diverse).
//   - off_hours_burst signal feeder: entropy of long-lived per-hour
//     baseline distribution (low entropy = sender uses a few specific
//     hours of day; high = sends evenly across hours).
func shannonEntropy[N int64 | float64](counts []N) float64 {
	var total float64
	for _, c := range counts {
		if c > 0 {
			total += float64(c)
		}
	}
	if total == 0 {
		return 0
	}
	var h float64
	for _, c := range counts {
		if c <= 0 {
			continue
		}
		p := float64(c) / total
		h -= p * math.Log2(p)
	}
	return h
}

// recipientDomainCounts collapses a map (domain → count) into a flat
// slice suitable for shannonEntropy. Order does not matter for
// entropy — it's a symmetric function of the count distribution — but
// we sort by domain in the store query to keep tests deterministic.
func recipientDomainCounts(m map[string]int64) []int64 {
	out := make([]int64, 0, len(m))
	for _, c := range m {
		out = append(out, c)
	}
	return out
}
