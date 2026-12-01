# Domain spray detection
#
# Legitimate transactional mail touches a small set of recipient domains.
# Spam lists span many domains because they're purchased/scraped. Using
# the unique_recipient_domains_last_hour counter, detect senders whose
# destination diversity looks more like a spam list than a user's
# address book.
#
# Calibration: 10 unique domains in 1 hour is an aggressive threshold
# for a shared relay whose members are small senders (one-to-one with
# their users). Legitimate bulk newsletter senders would cross this
# easily; they should not be using the cooperative relay — dedicated
# ESP IPs exist for that. Label is observational first; tighten to a
# reject verdict once we have real traffic to calibrate against.

Import(rules=['models/relay.sml'])

DomainSpray = Rule(
    when_all=[
        EventType == 'relay_attempt',
        UniqueRecipientDomainsLastHour != None,
        UniqueRecipientDomainsLastHour > 10,
    ],
    description='> 10 unique recipient domains in last hour — possible spray'
)

WhenRules(
    rules_any=[DomainSpray],
    then=[
        LabelAdd(entity=SenderDID, label='domain_spray', expires_after=TimeDelta(hours=6)),
    ],
)

# Extreme spray: >30 unique domains in an hour from a standard sender is
# treated as a likely list blast. Operator-approved enterprise/platform
# accounts may legitimately reach a broad community, so their account class
# is exempt from THIS traffic-shape block only. Other T&S protections remain.
ExtremeSpray = Rule(
    when_all=[
        EventType == 'relay_attempt',
        AccountClass != 'enterprise',
        UniqueRecipientDomainsLastHour != None,
        UniqueRecipientDomainsLastHour > 30,
    ],
    description='> 30 unique recipient domains in last hour — hard reject'
)

WhenRules(
    rules_any=[ExtremeSpray],
    then=[
        LabelAdd(entity=SenderDID, label='domain_spray_suspended'),
        DeclareVerdict(verdict='reject'),
    ],
)
