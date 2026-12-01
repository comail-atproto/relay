# Extreme bulk detection
#
# The base bulk_sender rule in bulk_sender.sml catches >5 recipients
# per message. This one catches >50 recipients per message, which is
# not a legitimate transactional pattern — it's list-blasting. Reject
# at the Osprey layer so it shows up in the audit trail even if the
# relay's own rate-limit would eventually catch the consequences.

Import(rules=['models/relay.sml'])

ExtremeBulkMessage = Rule(
    when_all=[
        EventType == 'relay_attempt',
        RecipientCount != None,
        RecipientCount > 50,
    ],
    description='Message sent to more than 50 recipients in a single batch'
)

WhenRules(
    rules_any=[ExtremeBulkMessage],
    then=[
        LabelAdd(entity=SenderDID, label='extreme_bulk', expires_after=TimeDelta(days=3)),
        DeclareVerdict(verdict='reject'),
    ],
)

# Warming-period members should never be sending to more than a couple
# recipients per message. New members + any bulk = suspicious.
WarmingBulkMismatch = Rule(
    when_all=[
        EventType == 'relay_attempt',
        MemberAgeDays != None,
        MemberAgeDays < 7,
        RecipientCount != None,
        RecipientCount > 2,
    ],
    description='Warming-period member sending to more than 2 recipients — pattern mismatch'
)

WhenRules(
    rules_any=[WarmingBulkMismatch],
    then=[
        LabelAdd(entity=SenderDID, label='warming_bulk_mismatch', expires_after=TimeDelta(days=1)),
    ],
)
