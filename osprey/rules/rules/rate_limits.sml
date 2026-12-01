# Rate limit event tracking
#
# When the relay rejects a message for rate limiting, record it in Osprey
# so we can investigate patterns (e.g., a member repeatedly hitting limits
# may need a limit increase or may be compromised).

Import(rules=['models/relay.sml'])

RateLimitRejection = Rule(
    when_all=[
        EventType == 'relay_rejected',
        RejectReason != None,
        TextContains(text=RejectReason, phrase='rate')
    ],
    description='Message rejected due to rate limiting'
)

WhenRules(
    rules_any=[RateLimitRejection],
    then=[
        LabelAdd(entity=SenderDID, label='rate_limited', expires_after=TimeDelta(hours=1))
    ]
)
