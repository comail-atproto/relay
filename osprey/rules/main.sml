# comail relay rules — Osprey entry point
#
# Event types emitted by the relay:
#   relay_attempt      — SMTP submission accepted for delivery
#   relay_rejected     — SMTP submission rejected (auth, rate, label)
#   delivery_result    — Message delivered or bounced (terminal state)
#   bounce_received    — Inbound bounce DSN processed
#   member_suspended   — Member auto-suspended (bounce rate)
#   complaint_received — FBL / ARF complaint from Gmail/Yahoo/Microsoft
#
# Entity types:
#   SenderDID        — atproto DID (did:plc:...)
#   SenderDomain     — registered sending domain
#   RecipientDomain  — destination mail domain

Import(rules=['models/relay.sml'])

Require(rule='rules/warming.sml')
Require(rule='rules/bounce_reputation.sml')
Require(rule='rules/rate_limits.sml')
Require(rule='rules/bulk_sender.sml')
Require(rule='rules/trusted_sender.sml')
Require(rule='rules/velocity.sml')
Require(rule='rules/velocity_subhour.sml')
Require(rule='rules/domain_spray.sml')
Require(rule='rules/content_spray.sml')
Require(rule='rules/bulk_extreme.sml')
Require(rule='rules/gmail_gatekeeper.sml')
Require(rule='rules/reputation_lifecycle.sml')
Require(rule='rules/probing.sml')
Require(rule='rules/complaints.sml')

# Action-scoped files — Require'd statically so the Osprey UI's
# get_known_action_names (which globs actions/*.sml in validated_sources)
# enumerates them at validate-time. Without this the UI's event-stream
# action-name dropdown stays empty and the view never populates even
# when data is queryable. Rule logic still lives in rules/*.sml keyed
# on EventType; the action files are almost empty on purpose.
Require(rule='actions/relay_attempt.sml')
Require(rule='actions/relay_rejected.sml')
Require(rule='actions/delivery_result.sml')
Require(rule='actions/bounce_received.sml')
Require(rule='actions/member_suspended.sml')
Require(rule='actions/complaint_received.sml')
