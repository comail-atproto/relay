# Sender lifecycle & reputation progression
#
# Models the graduated trust curve a sender moves along as they build
# history. Each milestone is its own label so the ops UI can display a
# sender's maturity at a glance without having to query historical counts.

Import(rules=['models/relay.sml'])

# First successful delivery — the signal that a brand-new member's
# infrastructure works end-to-end. Label lasts long enough that other
# rules can check "has this member ever succeeded?"
FirstSuccessfulSend = Rule(
    when_all=[
        EventType == 'delivery_result',
        DeliveryStatus == 'sent',
        SendCount != None,
        SendCount < 2,
    ],
    description='Member first successful delivery'
)

WhenRules(
    rules_any=[FirstSuccessfulSend],
    then=[
        LabelAdd(entity=SenderDID, label='first_success', expires_after=TimeDelta(days=90)),
    ],
)

# Graduated senders: 1000+ sends, never hit any reputation label.
# These members should graduate to looser rate limits + skip warming checks.
# The relay currently has fixed limits — adopting this label as a rate-limit
# input is a separate feature, but defining the label now lets the ops UI
# highlight members who are eligible.
HighlyTrustedSender = Rule(
    when_all=[
        EventType == 'relay_attempt',
        SendCount != None,
        SendCount >= 1000,
        HardBouncesLast24h != None,
        HardBouncesLast24h == 0,
        not HasLabel(entity=SenderDID, label='auto_suspended'),
        not HasLabel(entity=SenderDID, label='gmail_hard_bounce'),
        not HasLabel(entity=SenderDID, label='probing_activity'),
    ],
    description='1000+ clean sends, no active reputation penalties — highly trusted'
)

WhenRules(
    rules_any=[HighlyTrustedSender],
    then=[
        LabelAdd(entity=SenderDID, label='highly_trusted', expires_after=TimeDelta(days=30)),
    ],
)

# Sustained bounce burst: 10+ hard bounces in 24h is a signal that either
# the sender's list is stale or they're being targeted (list-bombed as
# cover for phishing). Either way: label + investigate.
BounceBurst24h = Rule(
    when_all=[
        EventType == 'relay_attempt',
        HardBouncesLast24h != None,
        HardBouncesLast24h >= 10,
    ],
    description='>= 10 hard bounces in the last 24 hours'
)

WhenRules(
    rules_any=[BounceBurst24h],
    then=[
        LabelAdd(entity=SenderDID, label='bounce_burst', expires_after=TimeDelta(hours=24)),
    ],
)
