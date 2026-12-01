# Velocity / burst detection
#
# Operates on the sends_last_hour counter that the relay pre-computes
# and embeds in every relay_attempt event. Thresholds are tuned for
# current low-volume operation — raise as real members onboard.
#
# Progressive response:
#   - New members in warming period get flagged at a much lower threshold
#     because they shouldn't burst at all
#   - Established members get a higher tolerance — a legitimate send-batch
#     from a real marketing campaign can spike briefly
#   - Extreme velocity at any tenure is a compromise indicator

Import(rules=['models/relay.sml'])

# Brand new members should not be sending anywhere near the rate-limit ceiling.
# If they're hitting even 20 in their first hour, they're probably automating
# a contact list that they shouldn't be automating yet. Label but don't reject —
# the hourly rate limit in the relay is authoritative.
BrandNewMemberHighVelocity = Rule(
    when_all=[
        EventType == 'relay_attempt',
        MemberAgeDays != None,
        MemberAgeDays < 1,
        SendsLastHour != None,
        SendsLastHour >= 20,
    ],
    description='Brand-new member (<1 day) sending at high velocity'
)

WhenRules(
    rules_any=[BrandNewMemberHighVelocity],
    then=[
        LabelAdd(entity=SenderDID, label='new_member_suspicious', expires_after=TimeDelta(hours=24)),
    ],
)

# Warming period (< 7 days) + sustained burst. Slightly more permissive than
# day-one but still well below the 100/hr hard cap.
WarmingMemberBurst = Rule(
    when_all=[
        EventType == 'relay_attempt',
        MemberAgeDays != None,
        MemberAgeDays < 7,
        SendsLastHour != None,
        SendsLastHour >= 50,
    ],
    description='Warming-period member (< 7 days) sustained burst > 50/hr'
)

WhenRules(
    rules_any=[WarmingMemberBurst],
    then=[
        LabelAdd(entity=SenderDID, label='burst_warming', expires_after=TimeDelta(hours=6)),
    ],
)

# Established members (past warming). A sustained high-velocity burst by
# an established sender usually indicates a legitimate campaign OR a
# compromised account. Label so the ops UI surfaces it for review.
EstablishedMemberBurst = Rule(
    when_all=[
        EventType == 'relay_attempt',
        MemberAgeDays != None,
        MemberAgeDays >= 7,
        SendsLastHour != None,
        SendsLastHour >= 200,
    ],
    description='Established member sustained burst > 200/hr'
)

WhenRules(
    rules_any=[EstablishedMemberBurst],
    then=[
        LabelAdd(entity=SenderDID, label='burst_established', expires_after=TimeDelta(hours=12)),
    ],
)

# Extreme velocity from a standard sender is an auto-suspend signal. An
# operator-approved enterprise sender can legitimately reach this static
# threshold, and the relay's configured member limit remains authoritative
# for throughput. Other safety rules and existing suspension labels still
# apply to enterprise senders.
ExtremeVelocity = Rule(
    when_all=[
        EventType == 'relay_attempt',
        AccountClass != 'enterprise',
        SendsLastHour != None,
        SendsLastHour >= 500,
    ],
    description='Standard sender at extreme velocity (>= 500/hr) — auto-suspend candidate'
)

WhenRules(
    rules_any=[ExtremeVelocity],
    then=[
        LabelAdd(entity=SenderDID, label='auto_suspended'),
        DeclareVerdict(verdict='reject'),
    ],
)
