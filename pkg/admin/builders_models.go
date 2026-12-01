// SPDX-License-Identifier: AGPL-3.0-or-later
package admin

import (
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Version 1 response fields are explicit: database additions cannot expand the API.
type buildersInboundWebhookResponse struct {
	ID            int64
	OwnerDID      string
	URL           string
	PayloadMode   string
	StaticHeaders map[string]string
	CreatedAt     time.Time
	DisabledAt    time.Time
}

func buildersInboundWebhook(value *relaystore.InboundWebhookEndpoint) *buildersInboundWebhookResponse {
	response := &buildersInboundWebhookResponse{
		ID:            value.ID,
		OwnerDID:      value.OwnerDID,
		URL:           value.URL,
		PayloadMode:   value.PayloadMode,
		StaticHeaders: value.StaticHeaders,
		CreatedAt:     value.CreatedAt,
		DisabledAt:    value.DisabledAt,
	}
	return response
}

type buildersMemberResponse struct {
	DID                  string
	Status               string
	SuspendReason        string
	SendCount            int64
	HourlyLimit          int
	DailyLimit           int
	Plan                 string
	FoundingMember       bool
	DIDVerified          bool
	TermsAcceptedAt      time.Time
	TermsVersion         string
	ContactEmail         string
	EmailVerified        bool
	EmailVerifyExpires   time.Time
	PendingEmail         string
	WarmingOverride      string
	AccountClass         string
	CreatedAt            time.Time
	UpdatedAt            time.Time
	DomainCap            int
	DomainCapReason      string
	CurrentTier          string
	EffectiveHourlyLimit int
	EffectiveDailyLimit  int
	WarmingDay           int
	WarmingTotalDays     int
}

func buildersMember(value *relaystore.Member) *buildersMemberResponse {
	cap, reason := EffectiveDomainCapForAccount(value)
	warming := relay.DefaultWarmingConfig()
	now := time.Now().UTC()
	hourly, daily := relay.WarmingLimitsWithOverride(warming, value.WarmingOverride, value.CreatedAt, now, value.HourlyLimit, value.DailyLimit)
	response := &buildersMemberResponse{
		DID:                  value.DID,
		Status:               value.Status,
		SuspendReason:        value.SuspendReason,
		SendCount:            value.SendCount,
		HourlyLimit:          value.HourlyLimit,
		DailyLimit:           value.DailyLimit,
		Plan:                 value.Plan,
		FoundingMember:       value.FoundingMember,
		DIDVerified:          value.DIDVerified,
		TermsAcceptedAt:      value.TermsAcceptedAt,
		TermsVersion:         value.TermsVersion,
		ContactEmail:         value.ContactEmail,
		EmailVerified:        value.EmailVerified,
		EmailVerifyExpires:   value.EmailVerifyExpires,
		PendingEmail:         value.PendingEmail,
		WarmingOverride:      value.WarmingOverride,
		AccountClass:         value.AccountClass,
		CreatedAt:            value.CreatedAt,
		UpdatedAt:            value.UpdatedAt,
		DomainCap:            cap,
		DomainCapReason:      reason,
		CurrentTier:          relay.MemberTierWithOverride(warming, value.WarmingOverride, value.CreatedAt, now),
		EffectiveHourlyLimit: hourly,
		EffectiveDailyLimit:  daily,
		WarmingDay:           relay.WarmingDay(warming, value.CreatedAt, now),
		WarmingTotalDays:     relay.WarmingTotalDays(warming),
	}
	return response
}

type buildersDomainResponse struct {
	Domain              string
	DID                 string
	DKIMSelector        string
	DKIMRSARecord       string `json:",omitempty"`
	DKIMEdRecord        string `json:",omitempty"`
	ForwardTo           string
	ContactEmail        string
	AttestationRkey     string
	CreatedAt           time.Time
	LastUsedAt          time.Time
	KeyRegeneratedAt    time.Time
	WarmingPhase        string
	WarmStartAt         time.Time
	WarmingOverride     string
	HourlyLimitOverride int
	DailyLimitOverride  int
}

func buildersDomain(value *relaystore.MemberDomain) *buildersDomainResponse {
	response := &buildersDomainResponse{
		Domain:              value.Domain,
		DID:                 value.DID,
		DKIMSelector:        value.DKIMSelector,
		DKIMRSARecord:       value.DKIMRSARecord,
		DKIMEdRecord:        value.DKIMEdRecord,
		ForwardTo:           value.ForwardTo,
		ContactEmail:        value.ContactEmail,
		AttestationRkey:     value.AttestationRkey,
		CreatedAt:           value.CreatedAt,
		LastUsedAt:          value.LastUsedAt,
		KeyRegeneratedAt:    value.KeyRegeneratedAt,
		WarmingPhase:        value.WarmingPhase,
		WarmStartAt:         value.WarmStartAt,
		WarmingOverride:     value.WarmingOverride,
		HourlyLimitOverride: value.HourlyLimitOverride,
		DailyLimitOverride:  value.DailyLimitOverride,
	}
	if keys, err := relay.DKIMKeysFromStored(value.DKIMSelector, value.DKIMRSAPriv, value.DKIMEdPriv); err == nil {
		response.DKIMRSARecord, response.DKIMEdRecord = keys.RSADNSRecord(), keys.EdDNSRecord()
	}
	return response
}
