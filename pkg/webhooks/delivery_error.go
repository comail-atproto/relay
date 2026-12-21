// SPDX-License-Identifier: AGPL-3.0-or-later

package webhooks

const deliveryErrorMaxRunes = 200

// TruncateDeliveryError caps list errors at 200 runes, including the ellipsis.
// Delivery detail responses retain the full error.
func TruncateDeliveryError(err string) string {
	r := []rune(err)
	if len(r) <= deliveryErrorMaxRunes {
		return err
	}
	return string(r[:deliveryErrorMaxRunes-1]) + "…"
}
