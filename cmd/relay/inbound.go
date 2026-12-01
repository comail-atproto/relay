// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relay/dmarc"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
	"github.com/comail-atproto/comail-relay/pkg/webhooks"

	"github.com/emersion/go-msgauth/dkim"
)

// fblNotifierFunc reports complaints attributed to known members.
// main binds it to the admin notifier after constructing the admin API.
type fblNotifierFunc func(ctx context.Context, memberDID, senderDomain, recipientDomain, feedbackType, provider string)

type inboundDeps struct {
	apps            *applicationServices
	cfg             *RelayConfig
	lifecycle       context.Context
	store           *relaystore.Store
	accounts        relay.AccountReader
	metrics         *relay.Metrics
	ospreyEmitter   *osprey.Emitter
	bounceProcessor *relay.BounceProcessor
	// sentinel records sender bounces and complaints; its hooks accept a nil receiver.
	sentinel *sentinel.Engine
	// webhookEmitter sends complaint events to member webhook endpoints; nil disables it.
	webhookEmitter *webhooks.Emitter
	// verpSigner must be shared with outbound submission and warmup so their
	// bounce tokens verify. Nil retains legacy behavior without HMAC verification.
	verpSigner *relay.VERPSigner
	// operatorKeys must be the outbound operator signing keys, not a new keypair.
	// The FBL verifier uses these keys with cfg.OperatorDKIMDomain.
	operatorKeys *relay.DKIMKeys
}

// inboundSetup returns the server, member lookup cache, and notifier setters.
// main binds the notifiers after constructing the admin API.
type inboundSetup struct {
	Server                *relay.InboundServer
	MemberHashCache       *relay.MemberHashCache
	SetFBLNotifier        func(fblNotifierFunc)
	SetDMARCAlertNotifier func(relay.DMARCNotifier)
}

// setupInboundServer configures inbound bounces, replies, operator mail,
// aliases, webhooks, and feedback reports. main starts the listener.
func setupInboundServer(deps inboundDeps) inboundSetup {
	cfg := deps.cfg
	store := deps.store
	accounts := deps.accounts
	metrics := deps.metrics
	ospreyEmitter := deps.ospreyEmitter
	bounceProcessor := deps.bounceProcessor
	sentinelEngine := deps.sentinel

	// The admin API supplies the notifier later; threshold events still emit without it.
	dmarcAlerter := relay.NewDMARCAlerter(store, ospreyEmitter, nil, relay.DefaultDMARCAlertConfig())

	// Cache member-hash lookups to bound database work from unrecognized VERP tokens.
	memberHashCache := relay.NewMemberHashCache(relay.MemberHashCacheConfig{
		Rebuild: func() (map[string]string, error) {
			members, err := accounts.ListMembers(context.Background())
			if err != nil {
				return nil, err
			}
			out := make(map[string]string, len(members))
			for _, mb := range members {
				out[relay.MemberHashFromDID(mb.DID)] = mb.DID
			}
			senders, err := store.ListInboxDeliverySenders(context.Background())
			if err != nil {
				return nil, err
			}
			for _, did := range senders {
				out[relay.MemberHashFromDID(did)] = did
			}
			return out, nil
		},
		Metrics: metrics,
	})

	inboundMemberLookup := func(_ context.Context, memberHash string) (string, bool) {
		return memberHashCache.Lookup(memberHash)
	}

	inboundAddressFailureHandler := func(ctx context.Context, memberDID, recipient, status, details string) {
		recipientRedacted := loghash.Member(recipient)
		// Only permanent address failures create pool-wide suppressions.
		if added, err := bounceProcessor.RecordAddressFailure(ctx, memberDID, recipient, status, details); err != nil {
			log.Printf("inbound.bounce_suppression_error: did=%s recipient=%s error=%v",
				loghash.ForLog(memberDID), recipientRedacted, err)
		} else if added {
			metrics.SuppressionsRecorded.WithLabelValues(relaystore.SuppressionSourceBounce).Inc()
			log.Printf("inbound.bounce_suppressed: did=%s recipient=%s status=%s",
				loghash.ForLog(memberDID), recipientRedacted, status)
		}
	}

	inboundBounceHandler := func(ctx context.Context, memberDID, recipient, bounceType, status, details string) {
		if bounceType == "hard" {
			metrics.BouncesTotal.WithLabelValues("hard").Inc()
		} else {
			metrics.BouncesTotal.WithLabelValues("soft").Inc()
		}

		ospreyEmitter.Emit(ctx, osprey.EventData{
			EventType:       osprey.EventBounceReceived,
			SenderDID:       memberDID,
			RecipientDomain: recipientDomain(recipient),
			BounceType:      bounceType,
			Details:         details,
		})

		if bounceType != "hard" {
			if err := bounceProcessor.RecordSoftBounce(ctx, memberDID, recipient, details); err != nil {
				log.Printf("inbound.soft_bounce_error: did=%s error=%v", loghash.ForLog(memberDID), err)
			}
			return
		}

		sentinelEngine.RecordBounce(ctx, memberDID, recipient)
		action, err := bounceProcessor.RecordBounce(ctx, memberDID, recipient, details)
		// Hash the entire member address: its domain could identify the member.
		recipientRedacted := loghash.Member(recipient)
		if err != nil {
			log.Printf("inbound.bounce_error: did=%s recipient=%s error=%v", memberDID, recipientRedacted, err)
		} else if action != "none" {
			log.Printf("inbound.bounce_action: did=%s recipient=%s bounce_type=%s action=%s", memberDID, recipientRedacted, bounceType, action)
			if action == "suspend" {
				ospreyEmitter.Emit(ctx, osprey.EventData{
					EventType: osprey.EventMemberSuspended,
					SenderDID: memberDID,
					Reason:    "bounce_rate_exceeded",
				})
			}
		}

		inboundAddressFailureHandler(ctx, memberDID, recipient, status, details)
	}

	// Inbound STARTTLS is optional. A loaded certificate reloads on renewal;
	// initial load failure leaves this listener without TLS.
	var inboundTLS *tls.Config
	if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		reloader, err := relay.NewCertReloader(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			log.Printf("inbound.tls_unavailable: error=%v (port 25 will run without STARTTLS until cert is provisioned)", err)
		} else {
			inboundTLS = &tls.Config{
				GetCertificate: reloader.GetCertificate,
				MinVersion:     tls.VersionTLS12,
			}
			log.Printf("inbound.tls_loaded: cert=%s key=%s reloader=auto starttls=opportunistic", cfg.TLSCertFile, cfg.TLSKeyFile)
		}
	}

	inboundServer := relay.NewInboundServer(relay.InboundConfig{
		ListenAddr:             cfg.InboundAddr,
		Domain:                 cfg.Domain,
		RateLimitMsgsPerMinute: cfg.InboundRateLimitMsgsPerMinute,
		RateLimitBurst:         cfg.InboundRateLimitBurst,
		TLSConfig:              inboundTLS,
	}, inboundBounceHandler, inboundMemberLookup)
	inboundServer.SetBounceAddressFailureHandler(inboundAddressFailureHandler)
	if err := inboundServer.SetDownstreamSMTPRoutes(cfg.DownstreamSMTPRoutes); err != nil {
		log.Fatalf("downstream SMTP routes: %v", err)
	}
	if err := inboundServer.SetDownstreamSMTPRoutesDirectory(cfg.DownstreamSMTPRoutesDirectory); err != nil {
		log.Fatalf("downstream SMTP routing directory: %v", err)
	}

	if err := configureInboxRecipient(inboundServer, cfg); err != nil {
		log.Fatalf("Inbox recipient classifier: %v", err)
	}

	// Persist the SRS key so replies forwarded before a restart still have verifiable bounces.
	srsKey, err := relay.LoadOrCreateUnsubKey(cfg.StateDir + "/srs.key")
	if err != nil {
		log.Fatalf("load srs key: %v", err)
	}
	srsRewriter := relay.NewSRSRewriter(srsKey, cfg.Domain)
	forwarder := relay.NewForwarder(srsRewriter, cfg.Domain)
	domainLookup := func(ctx context.Context, domain string) (string, bool) {
		_, forwardTo, found, err := accounts.GetDomainInboundRouting(ctx, domain)
		if err != nil || !found {
			return "", false
		}
		return forwardTo, true
	}
	inboundServer.SetReplyForwarding(domainLookup, forwarder, srsRewriter)

	// Enable alias forwarding and reuse the reply forwarder's SRS,
	// loop marker, hop limit, and message-smuggling checks.
	inboundServer.SetAliasForwarding(
		nil,
		newAliasResolver(accounts),
		newAliasForwardedTouch(store),
	)
	inboundServer.SetAccountRouting(func(ctx context.Context, domain string) (string, bool, error) {
		_, forwardTo, found, err := accounts.GetDomainInboundRouting(ctx, domain)
		return forwardTo, found, err
	}, accountAliasResolver(accounts, true))
	log.Printf("inbound.alias_forwarding.wired: enabled")

	// Verified alias VERP bounces increment the alias count without disabling it.
	// Ownership and active-member checks are enforced by the resolver.
	inboundServer.SetAliasBounceHandler(newAliasBounceRecorder(store))
	log.Printf("inbound.alias_bounce.wired: record only, no auto-disable")

	// Webhook routes accept SMTP delivery only after persisting the raw message
	// for the delivery worker. Ingest currently supplies empty authResults;
	// this adapter stores them without recomputing authentication.
	inboundServer.SetWebhookEnqueuer(func(ctx context.Context, endpointID, aliasID int64, payload []byte, envelopeFrom, envelopeTo, authResults string) error {
		_, err := store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
			EndpointID:   endpointID,
			AliasID:      aliasID,
			Payload:      payload,
			EnvelopeFrom: envelopeFrom,
			EnvelopeTo:   envelopeTo,
			AuthResults:  authResults,
		})
		return err
	})
	inboundServer.SetApplicationBounceHandler(func(ctx context.Context, did string, report *relay.DSNReport) error {
		if !featureflags.OnFor(ctx, featureflags.ApplicationBounces, did) {
			return nil
		}
		matched, err := store.RecordApplicationDSN(ctx, did, report.OriginalRecipient, report.OriginalMessageID, report.Status, report.DiagCode)
		if err != nil {
			log.Printf("application_bounce.persist_error: error=%v", err)
		}
		if err == nil && !matched {
			log.Printf("application_bounce.unmatched: member=%s (no unique original message)", loghash.ForLog(did))
		}
		return err
	})
	log.Printf("inbound.webhook_enqueue.wired: cap=%d bytes (accept-then-queue, P2 worker drains)", relay.WebhookPayloadSizeCap)

	// Reuse the outbound signer backed by the persisted SRS key.
	// SRS and VERP use distinct token formats; nil retains legacy verification.
	if deps.verpSigner != nil {
		enableSignedVERPBounces(inboundServer, deps.verpSigner, store)
		log.Printf("inbound.verp_auth.enabled: hmac_key_loaded=true source=shared_outbound_signer replay_guard=relay_store")
	} else {
		log.Printf("inbound.verp_auth.disabled: no_shared_signer (legacy mode)")
	}

	// Verify complaint originals with the outbound operator keys and signing domain.
	// OperatorDKIMDomain can differ from cfg.Domain. Lookup uses these keys without DNS.
	operatorDKIMKeys := deps.operatorKeys
	if operatorDKIMKeys == nil {
		log.Printf("inbound.fbl_dkim.warn: operator_keys_nil (FBL reputation attribution disabled)")
	} else {
		inboundServer.SetFBLVerifier(newOperatorFBLVerifier(operatorDKIMKeys, cfg.OperatorDKIMDomain))
		log.Printf("inbound.fbl_dkim.enabled: selector=%s domain=%s source=shared_operator_keys", operatorDKIMKeys.Selector, cfg.OperatorDKIMDomain)
	}

	// Preserve DKIM-only attribution when no provider source filter is configured.
	if inboundServer.SetFBLAllowedCIDRs(cfg.FBLAllowedCIDRs) {
		if len(cfg.FBLAllowedCIDRs) == 0 {
			log.Printf("inbound.fbl_source_policy.dkim_only")
		} else {
			log.Printf("inbound.fbl_allowlist.enabled: cidrs=%v", cfg.FBLAllowedCIDRs)
		}
	} else {
		log.Printf("inbound.fbl_source_policy_unavailable: reports accepted; reputation attribution disabled")
	}
	inboundServer.SetFBLReportProcessor(store)

	// Forward operator mail when configured, including provider authorization messages.
	if cfg.OperatorForwardTo != "" || len(cfg.OperatorMailRecipients) > 0 {
		inboundServer.SetOperatorForwarding(forwarder, cfg.OperatorForwardTo)
		inboundServer.SetOperatorMailRecipients(cfg.OperatorMailRecipients)
		log.Printf("operator_forward.enabled: to=%s", cfg.OperatorForwardTo)
	} else {
		log.Printf("inbound.fbl.retention_metadata_only: operator_forward_to_unset")
	}
	inboundServer.SetMetrics(metrics)
	// Audit write failures log without rejecting accepted SMTP delivery.
	inboundServer.SetInboundLogger(&relayInboundLogger{store: store})
	log.Printf("inbound.reply_forwarding.enabled: srs_domain=%s", cfg.Domain)

	// Only attribute complaints to existing members. main binds the notifier
	// through the returned setter before starting the listener.
	var fblNotify fblNotifierFunc
	memberExists := func(ctx context.Context, did string) bool {
		m, err := accounts.GetMember(ctx, did)
		if err != nil {
			return false
		}
		if m != nil {
			return true
		}
		_, err = store.InboxDeliverySenderAge(ctx, did)
		return err == nil
	}
	// Authenticate DMARC reports received at postmaster, deduplicate and persist
	// them, and emit an event. The inbound path logs handler errors and still
	// forwards the original report to the configured operator mailbox.
	trustedReporters := cfg.DMARCTrustedReporterDomains
	if trustedReporters == nil {
		trustedReporters = relay.DefaultDMARCReporterDomains()
	}
	inboundServer.SetDMARCReportVerifier(&relay.DMARCReportVerifier{TrustedDomains: trustedReporters})
	inboundServer.SetDMARCHandler(func(ctx context.Context, inboundID int64, report *dmarc.AggregateReport) error {
		if report.AuthenticatedReporter == "" {
			return fmt.Errorf("dmarc report has no authenticated reporter")
		}
		composite := report.ReportMetadata.OrgName + ":" + report.ReportMetadata.ReportID
		if ingested, err := store.IsDMARCReportIngested(ctx, composite); err != nil {
			return fmt.Errorf("check dmarc dedup: %w", err)
		} else if ingested {
			log.Printf("dmarc: report already ingested org=%s id=%s", report.ReportMetadata.OrgName, report.ReportMetadata.ReportID)
			return nil
		}

		row := relaystore.DMARCReportRow{
			InboundID:     inboundID,
			ReportID:      composite,
			OrgName:       report.ReportMetadata.OrgName,
			ReporterEmail: report.ReportMetadata.Email,
			DateBegin:     time.Unix(report.ReportMetadata.DateRange.Begin, 0).UTC(),
			DateEnd:       time.Unix(report.ReportMetadata.DateRange.End, 0).UTC(),
			Domain:        report.PolicyPublished.Domain,
			Policy:        report.PolicyPublished.P,
			ADKIM:         report.PolicyPublished.ADKIM,
			ASPF:          report.PolicyPublished.ASPF,
			IngestedAt:    time.Now().UTC(),
			Records:       mapDMARCRecords(report.Records),
		}
		if _, err := store.InsertDMARCReport(ctx, row); err != nil {
			if errors.Is(err, relaystore.ErrDMARCReportExists) {
				// A concurrent insert or duplicate delivery is already accounted for.
				return nil
			}
			return fmt.Errorf("insert dmarc report: %w", err)
		}

		ospreyEmitter.Emit(ctx, osprey.EventData{
			EventType:         osprey.EventDMARCReportIngested,
			SenderDomain:      row.Domain,
			ReporterOrg:       row.OrgName,
			DMARCReportDomain: row.Domain,
			DMARCReportID:     row.ReportID,
			DMARCRecordCount:  len(row.Records),
		})
		log.Printf("dmarc: ingested report org=%s domain=%s records=%d", row.OrgName, row.Domain, len(row.Records))

		// Alert failures must not affect the reporter's SMTP acknowledgment.
		dmarcAlerter.EvaluateReport(ctx, report)
		return nil
	})
	log.Printf("inbound.dmarc.enabled: inbox=postmaster@%s", cfg.Domain)

	inboundServer.SetFBL(func(ctx context.Context, memberDID, senderDomain, recipientDomain, feedbackType, providerUA string, arrival time.Time) {
		provider := normalizeProviderUA(providerUA)
		metrics.ComplaintsTotal.WithLabelValues(feedbackType, provider).Inc()
		ospreyEmitter.Emit(ctx, osprey.EventData{
			EventType:       osprey.EventComplaintReceived,
			SenderDID:       memberDID,
			SenderDomain:    senderDomain,
			RecipientDomain: recipientDomain,
			FeedbackType:    feedbackType,
			ProviderUA:      providerUA,
		})
		sentinelEngine.RecordComplaint(ctx, memberDID)
		if deps.webhookEmitter != nil {
			// Without a message ID, deduplicate by sender domain, recipient domain,
			// arrival second, and feedback type.
			idempotencyKey := fmt.Sprintf("%s|%s|%d|%s",
				senderDomain, recipientDomain, arrival.Unix(), feedbackType)
			deps.webhookEmitter.Emit(ctx, memberDID, senderDomain,
				relaystore.WebhookEventMessageComplained,
				idempotencyKey,
				map[string]any{
					"feedbackType":    feedbackType,
					"senderDomain":    senderDomain,
					"recipientDomain": recipientDomain,
					"provider":        provider,
					"arrival":         arrival.UTC().Format(time.RFC3339),
				})
		}
		if fblNotify != nil {
			fblNotify(ctx, memberDID, senderDomain, recipientDomain, feedbackType, provider)
		}
	}, memberExists)
	log.Printf("inbound.fbl.enabled: inbox=fbl@%s", cfg.Domain)

	return inboundSetup{
		Server:          inboundServer,
		MemberHashCache: memberHashCache,
		SetFBLNotifier:  func(fn fblNotifierFunc) { fblNotify = fn },
		SetDMARCAlertNotifier: func(n relay.DMARCNotifier) {
			dmarcAlerter.SetNotifier(n)
		},
	}
}

// enableSignedVERPBounces authenticates Return-Paths and deduplicates reputation
// updates durably. Replayed address failures can still create a suppression.
func enableSignedVERPBounces(server *relay.InboundServer, signer *relay.VERPSigner, claims relay.BounceReplayGuard) {
	server.SetVERPSigner(signer)
	server.SetBounceReplayGuard(claims)
}

func newAliasResolver(accounts relay.AccountReader) relay.AliasResolver {
	resolve := accountAliasResolver(accounts, false)
	return func(ctx context.Context, localpart, domain string) (string, int64, string, string, int64, bool) {
		target, id, owner, kind, endpoint, ok, err := resolve(ctx, localpart, domain)
		if err != nil {
			log.Printf("inbound.alias.resolve_error: error=%v", err)
		}
		if !ok {
			return "", 0, "", "", 0, false
		}
		return target, id, owner, kind, endpoint, true
	}
}

func accountAliasResolver(accounts relay.AccountReader, split bool) relay.AccountAliasResolver {
	ownerAllowed := func(ctx context.Context, did, domain string) (bool, error) {
		member, domains, err := accounts.GetMemberWithDomains(ctx, did)
		if err != nil || member == nil || member.Status != relaystore.StatusActive {
			return false, err
		}
		if split {
			pending, err := accounts.IsDeletionPending(ctx, did)
			if err != nil || pending {
				return false, err
			}
		}
		for _, owned := range domains {
			if strings.EqualFold(owned.Domain, domain) {
				return true, nil
			}
		}
		return false, nil
	}
	return func(ctx context.Context, localpart, domain string) (string, int64, string, string, int64, bool, error) {
		alias, found, err := accounts.ResolveAlias(ctx, localpart, domain)
		if err != nil {
			return "", 0, "", "", 0, false, err
		}
		if found {
			ok, err := ownerAllowed(ctx, alias.DID, domain)
			return alias.TargetEmail, alias.ID, alias.DID, "email", 0, ok, err
		}
		route, found, err := accounts.ResolveInboundRoute(ctx, localpart, domain)
		if err != nil || !found {
			return "", 0, "", "", 0, false, err
		}
		ok, err := ownerAllowed(ctx, route.OwnerDID, domain)
		return "", route.ID, route.OwnerDID, "webhook", route.WebhookEndpointID, ok, err
	}
}

func newAliasForwardedTouch(store *relaystore.Store) func(ctx context.Context, aliasID int64) {
	return func(ctx context.Context, aliasID int64) {
		if err := store.TouchAliasForwarded(ctx, aliasID); err != nil {
			log.Printf("inbound.alias.touch_error: alias_id=%d error=%v", aliasID, err)
		}
	}
}

// newAliasBounceRecorder records verified alias bounces after SMTP acceptance.
// Store errors log without propagating; unknown IDs update no rows.
func newAliasBounceRecorder(store *relaystore.Store) func(ctx context.Context, aliasID int64) {
	return func(ctx context.Context, aliasID int64) {
		if err := store.IncrementAliasBounce(ctx, aliasID); err != nil {
			log.Printf("inbound.alias_bounce.record_error: alias_id=%d error=%v", aliasID, err)
		}
	}
}

// newOperatorFBLVerifier accepts an original message signed by the trusted
// operator keys and domain. Unsigned messages and unrelated signatures fail.
// The in-memory TXT lookup avoids a DNS dependency.
func newOperatorFBLVerifier(keys *relay.DKIMKeys, domain string) relay.FBLVerifier {
	rsaRecord := keys.RSADNSRecord()
	edRecord := keys.EdDNSRecord()
	rsaSel := keys.RSASelectorName()
	edSel := keys.EdSelectorName()
	lookupTXT := func(name string) ([]string, error) {
		switch name {
		case rsaSel + "._domainkey." + domain:
			return []string{rsaRecord}, nil
		case edSel + "._domainkey." + domain:
			return []string{edRecord}, nil
		default:
			return nil, nil
		}
	}
	return func(originalMsgBytes []byte) bool {
		verifs, verifyErr := dkim.VerifyWithOptions(bytes.NewReader(originalMsgBytes), &dkim.VerifyOptions{
			LookupTXT: lookupTXT,
		})
		if verifyErr != nil && verifyErr != dkim.ErrTooManySignatures {
			return false
		}
		for _, v := range verifs {
			if v.Err == nil && strings.EqualFold(v.Domain, domain) && dkimCoversFBLIdentity(v.HeaderKeys) {
				return true
			}
		}
		return false
	}
}

func dkimCoversFBLIdentity(headerKeys []string) bool {
	covered := make(map[string]bool, len(headerKeys))
	for _, key := range headerKeys {
		covered[strings.ToLower(key)] = true
	}
	return covered["message-id"] && covered["x-atmos-member-did"]
}

// mapDMARCRecords stores the first DKIM and SPF authentication domains for
// display. PolicyEvaluated supplies the aggregate alignment results even
// when a record includes multiple signatures.
func mapDMARCRecords(in []dmarc.Record) []relaystore.DMARCRecordRow {
	if len(in) == 0 {
		return nil
	}
	out := make([]relaystore.DMARCRecordRow, 0, len(in))
	for _, r := range in {
		row := relaystore.DMARCRecordRow{
			SourceIP:    r.Row.SourceIP,
			Count:       int64(r.Row.Count),
			Disposition: r.Row.PolicyEvaluated.Disposition,
			DKIMResult:  r.Row.PolicyEvaluated.DKIM,
			SPFResult:   r.Row.PolicyEvaluated.SPF,
			HeaderFrom:  r.Identifiers.HeaderFrom,
		}
		if len(r.AuthResults.DKIM) > 0 {
			row.DKIMDomain = r.AuthResults.DKIM[0].Domain
		}
		if len(r.AuthResults.SPF) > 0 {
			row.SPFDomain = r.AuthResults.SPF[0].Domain
		}
		out = append(out, row)
	}
	return out
}
