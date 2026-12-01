# Bulk sender detection
#
# Flag members sending to many recipients per message. Not inherently
# bad, but worth tracking for pattern analysis.

Import(rules=['models/relay.sml'])

BulkMessage = Rule(
    when_all=[
        EventType == 'relay_attempt',
        RecipientCount != None,
        RecipientCount > 5
    ],
    description='Message sent to more than 5 recipients'
)

WhenRules(
    rules_any=[BulkMessage],
    then=[
        LabelAdd(entity=SenderDID, label='bulk_sender', expires_after=TimeDelta(days=1))
    ]
)
