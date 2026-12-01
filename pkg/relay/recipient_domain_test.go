// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import "testing"

func TestValidateRecipientDomain(t *testing.T) {
	for _, tc := range []struct {
		recipient string
		wantErr   bool
	}{
		{recipient: "migrated@example.com", wantErr: true},
		{recipient: "person@sub.example.net", wantErr: true},
		{recipient: "person@EXAMPLE.ORG.", wantErr: true},
		{recipient: "person@example.community", wantErr: false},
		{recipient: "person@notexample.com", wantErr: false},
		{recipient: "person@receiver.test", wantErr: false},
	} {
		t.Run(tc.recipient, func(t *testing.T) {
			err := ValidateRecipientDomain(tc.recipient)
			if (err != nil) != tc.wantErr {
				t.Errorf("ValidateRecipientDomain(%q) error = %v, wantErr %v", tc.recipient, err, tc.wantErr)
			}
		})
	}
}
