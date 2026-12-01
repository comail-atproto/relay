# Entity definitions for comail relay events
#
# These extract fields from relay event JSON. Every EntityJson needs
# `type=` (validator category) alongside `path=` (JSON field).

SenderDID: Entity[str] = EntityJson(type='SenderDID', path='$.sender_did', coerce_type=True)
SenderDomain: Entity[str] = EntityJson(type='SenderDomain', path='$.sender_domain', coerce_type=True, required=False)
AccountClass: Entity[str] = EntityJson(type='AccountClass', path='$.account_class', coerce_type=True, required=False)
RecipientDomain: Entity[str] = EntityJson(type='RecipientDomain', path='$.recipient_domain', coerce_type=True, required=False)
EventType: Entity[str] = EntityJson(type='EventType', path='$.event_type', coerce_type=True)
ActionName = GetActionName()

# Numeric fields
RecipientCount: Entity[int] = EntityJson(type='RecipientCount', path='$.recipient_count', coerce_type=True, required=False)
BounceRate: Entity[int] = EntityJson(type='BounceRate', path='$.bounce_rate', coerce_type=True, required=False)
SendCount: Entity[int] = EntityJson(type='SendCount', path='$.send_count', coerce_type=True, required=False)
MemberAgeDays: Entity[int] = EntityJson(type='MemberAgeDays', path='$.member_age_days', coerce_type=True, required=False)
SMTPCode: Entity[int] = EntityJson(type='SMTPCode', path='$.smtp_code', coerce_type=True, required=False)

# Status fields
DeliveryStatus: Entity[str] = EntityJson(type='DeliveryStatus', path='$.delivery_status', coerce_type=True, required=False)
RejectReason: Entity[str] = EntityJson(type='RejectReason', path='$.reject_reason', coerce_type=True, required=False)

# Velocity counters (pre-computed by the relay; SML has no windowed-count primitive)
SendsLastMinute: Entity[int] = EntityJson(type='SendsLastMinute', path='$.sends_last_minute', coerce_type=True, required=False)
SendsLast5Minutes: Entity[int] = EntityJson(type='SendsLast5Minutes', path='$.sends_last_5_minutes', coerce_type=True, required=False)
SendsLastHour: Entity[int] = EntityJson(type='SendsLastHour', path='$.sends_last_hour', coerce_type=True, required=False)
HardBouncesLast24h: Entity[int] = EntityJson(type='HardBouncesLast24h', path='$.hard_bounces_last_24h', coerce_type=True, required=False)
UniqueRecipientDomainsLastHour: Entity[int] = EntityJson(type='UniqueRecipientDomainsLastHour', path='$.unique_recipient_domains_last_hour', coerce_type=True, required=False)
SameContentRecipientsLastHour: Entity[int] = EntityJson(type='SameContentRecipientsLastHour', path='$.same_content_recipients_last_hour', coerce_type=True, required=False)

# FBL / ARF complaint fields. Only populated for event_type=complaint_received.
# FeedbackType is the ARF category ("abuse", "fraud", "not-spam", "virus").
# ProviderUA identifies the reporting provider, so rules can weight
# complaints by provider reliability (Gmail signal is higher quality
# than a small provider we haven't registered with).
FeedbackType: Entity[str] = EntityJson(type='FeedbackType', path='$.feedback_type', coerce_type=True, required=False)
ProviderUA: Entity[str] = EntityJson(type='ProviderUA', path='$.provider_ua', coerce_type=True, required=False)
