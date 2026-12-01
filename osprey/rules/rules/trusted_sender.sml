# Trusted sender promotion
#
# Members with 100+ sends and no high_bouncer label earn trusted status.
# This demonstrates Osprey's label-chaining: checking one label to
# conditionally apply another.

Import(rules=['models/relay.sml'])

EstablishedLowBounce = Rule(
    when_all=[
        EventType == 'relay_attempt',
        SendCount != None,
        SendCount >= 100,
        not HasLabel(entity=SenderDID, label='high_bouncer'),
        not HasLabel(entity=SenderDID, label='auto_suspended')
    ],
    description='Established sender with good reputation'
)

WhenRules(
    rules_any=[EstablishedLowBounce],
    then=[
        LabelAdd(entity=SenderDID, label='trusted_sender', expires_after=TimeDelta(days=30))
    ]
)
