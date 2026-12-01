// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateDeliverabilityRequest_MissingDID(t *testing.T) {
	a := &API{store: nil}
	r := httptest.NewRequest(http.MethodGet, "/member/deliverability", nil)
	_, herr := a.validateDeliverabilityRequest(r, "")
	if herr == nil {
		t.Fatal("expected error")
	}
	if herr.Status != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", herr.Status)
	}
}

func TestValidateDeliverabilityRequest_InvalidDID(t *testing.T) {
	a := &API{store: nil}
	r := httptest.NewRequest(http.MethodGet, "/member/deliverability?did=not-a-did", nil)
	_, herr := a.validateDeliverabilityRequest(r, "")
	if herr == nil {
		t.Fatal("expected error")
	}
	if herr.Status != http.StatusBadRequest {
		t.Errorf("status=%d, want 400", herr.Status)
	}
}

func TestValidateDeliverabilityRequest_MissingAuth(t *testing.T) {
	a := &API{store: nil}
	r := httptest.NewRequest(http.MethodGet, "/member/deliverability?did=did:plc:aaaaaaaabbbbbbbbcccccccc", nil)
	_, herr := a.validateDeliverabilityRequest(r, "")
	if herr == nil {
		t.Fatal("expected error")
	}
	if herr.Status != http.StatusUnauthorized {
		t.Errorf("status=%d, want 401", herr.Status)
	}
}
