# Content spray detection (bulk/newsletter enforcement)
#
# Transactional email has unique bodies per recipient: password resets
# contain tokens, verification emails contain codes, account notifications
# include user-specific details. The content fingerprint (sha256 of
# normalized subject+body) naturally differs for each recipient.
#
# Newsletter/marketing/bulk mail sends the SAME body to many recipients.
# same_content_recipients_last_hour counts distinct recipients who got
# the same fingerprint from this sender in the last hour.
#
# Fingerprint normalization is deliberately gentle (lowercase and
# collapse blank lines), so per-recipient tokens produce different
# fingerprints for transactional messages.
#
# Privacy: the relay stores only the sha256 hash, never email addresses
# or body content. The counter is a scalar — Osprey sees only the number.

Import(rules=['models/relay.sml'])

# Moderate content spray: same body to 15+ unique recipients in an hour.
# Observational label only — no verdict — because the upper bound on
# legitimate small-scale "send the same announcement to a dozen friends"
# style use cannot be ruled out for the cooperative's audience. The
# 12h-expiring label feeds into reputation rules and gives operators a
# trail without surprising members with rejects.
ContentSpray = Rule(
    when_all=[
        EventType == 'relay_attempt',
        SameContentRecipientsLastHour != None,
        SameContentRecipientsLastHour >= 15,
    ],
    description='Same message body sent to 15+ unique recipients in last hour'
)

WhenRules(
    rules_any=[ContentSpray],
    then=[
        LabelAdd(entity=SenderDID, label='content_spray', expires_after=TimeDelta(hours=12)),
    ],
)

# Extreme content spray: same body to 50+ unique recipients in an hour.
# No legitimate transactional pattern produces this; it's bulk mail. The
# cooperative is not an ESP — list operators belong on dedicated infra
# whose IP reputation is theirs alone. Relay enforces the 3-day label for
# non-enterprise senders; enterprise accounts have a traffic-shape exception.
# Relay enforces labels rather than the reject verdict.
ExtremeContentSpray = Rule(
    when_all=[
        EventType == 'relay_attempt',
        SameContentRecipientsLastHour != None,
        SameContentRecipientsLastHour >= 50,
    ],
    description='Same message body sent to 50+ unique recipients in last hour — bulk mail reject'
)

WhenRules(
    rules_any=[ExtremeContentSpray],
    then=[
        LabelAdd(entity=SenderDID, label='content_spray_extreme', expires_after=TimeDelta(days=3)),
        DeclareVerdict(verdict='reject'),
    ],
)
