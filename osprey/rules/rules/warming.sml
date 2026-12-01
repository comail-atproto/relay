# Warming + ramping period detection
#
# New members pass through two reduced-cap tiers before reaching their
# configured per-member limits:
#   warming_period — 0..7 days (tight caps: 5/hr, 20/day default)
#   ramping_period — 8..14 days (looser caps: 20/hr, 100/day default)
#
# The relay enforces the tier caps at SMTP accept time. These labels exist
# so downstream consumers (atproto labeler, ops UI, operator-facing rules)
# can see which tier a sender is in and adjust their own filters. Labels
# decay naturally via expires_after — once the member ages past the tier
# window the rule stops firing on new events, and any prior labels fall off.

Import(rules=['models/relay.sml'])

WarmingPeriod = Rule(
    when_all=[
        EventType == 'relay_attempt',
        MemberAgeDays != None,
        MemberAgeDays <= 7
    ],
    description='Member is in warming period (0..7 days old)'
)

WhenRules(
    rules_any=[WarmingPeriod],
    then=[
        LabelAdd(entity=SenderDID, label='warming_period', expires_after=TimeDelta(days=7))
    ]
)

RampingPeriod = Rule(
    when_all=[
        EventType == 'relay_attempt',
        MemberAgeDays != None,
        MemberAgeDays > 7,
        MemberAgeDays <= 14
    ],
    description='Member is in ramping period (8..14 days old)'
)

WhenRules(
    rules_any=[RampingPeriod],
    then=[
        LabelAdd(entity=SenderDID, label='ramping_period', expires_after=TimeDelta(days=7))
    ]
)
