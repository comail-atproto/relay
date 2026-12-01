# Bounce rate reputation tracking
#
# Monitors delivery results and labels senders with high bounce rates.
# comail auto-suspends at 10%; Osprey provides the audit trail
# and can flag the 5% warning threshold for investigation.

Import(rules=['models/relay.sml'])

# Hard bounce detected
HardBounce = Rule(
    when_all=[
        EventType == 'delivery_result',
        DeliveryStatus == 'bounced',
        SMTPCode != None,
        SMTPCode >= 500
    ],
    description='Hard bounce (5xx SMTP code)'
)

# Soft bounce detected
SoftBounce = Rule(
    when_all=[
        EventType == 'delivery_result',
        DeliveryStatus == 'bounced',
        SMTPCode != None,
        SMTPCode < 500
    ],
    description='Soft bounce (4xx SMTP code)'
)

# Bounce rate above warning threshold
HighBounceRate = Rule(
    when_all=[
        EventType == 'delivery_result',
        BounceRate != None,
        BounceRate >= 5
    ],
    description='Bounce rate above 5% warning threshold'
)

# Bounce rate triggers auto-suspension
CriticalBounceRate = Rule(
    when_all=[
        EventType == 'delivery_result',
        BounceRate != None,
        BounceRate >= 10
    ],
    description='Bounce rate above 10% auto-suspension threshold'
)

# Label high bouncers for investigation
WhenRules(
    rules_any=[HighBounceRate],
    then=[
        LabelAdd(entity=SenderDID, label='high_bouncer', expires_after=TimeDelta(days=7))
    ]
)

# Label auto-suspended senders
WhenRules(
    rules_any=[CriticalBounceRate],
    then=[
        LabelAdd(entity=SenderDID, label='auto_suspended'),
        DeclareVerdict(verdict='reject')
    ]
)

# Track destination domains with high bounce rates
WhenRules(
    rules_any=[HardBounce],
    then=[
        LabelAdd(entity=RecipientDomain, label='high_bounce_destination', expires_after=TimeDelta(days=1))
    ]
)
