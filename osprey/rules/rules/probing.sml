# Probing / reconnaissance detection
#
# Relay rejections (relay_rejected events) emitted because a sender lacks
# the required labeler labels OR because they exceed a rate limit are, in
# aggregate, a reconnaissance signal. Someone is trying to find weaknesses.
#
# Per-event labeling (each rejection tagged) lets the ops UI surface
# patterns across sessions even without correlation primitives in SML.

Import(rules=['models/relay.sml'])

# Rejection reason contains 'label' → missing/denied labels at auth.
LabelDeniedRejection = Rule(
    when_all=[
        EventType == 'relay_rejected',
        RejectReason != None,
        TextContains(text=RejectReason, phrase='label'),
    ],
    description='Rejection because member is missing required labeler labels'
)

WhenRules(
    rules_any=[LabelDeniedRejection],
    then=[
        LabelAdd(entity=SenderDID, label='probing_activity', expires_after=TimeDelta(hours=6)),
    ],
)

# Rejection reason contains 'suspended' → Osprey or rate-check suspension hit.
SuspendedRejection = Rule(
    when_all=[
        EventType == 'relay_rejected',
        RejectReason != None,
        TextContains(text=RejectReason, phrase='suspended'),
    ],
    description='Session attempted while member is suspended'
)

WhenRules(
    rules_any=[SuspendedRejection],
    then=[
        # Repeated probing while suspended is itself concerning — keep a
        # paper trail with a longer TTL than a fresh probe.
        LabelAdd(entity=SenderDID, label='suspended_retry', expires_after=TimeDelta(days=1)),
    ],
)
