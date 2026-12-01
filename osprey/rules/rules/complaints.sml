# Feedback Loop (FBL / ARF) complaint handling
#
# When a mailbox provider's user hits "spam" on a message we sent, the
# provider sends an ARF feedback-report. The relay parses it,
# attributes it to the sending member, and emits a
# complaint_received event. This file reacts to those events.
#
# Why we treat complaints as a first-class signal:
#  - Gmail/Yahoo/Microsoft weigh user-complaint-rate more heavily than
#    bounce rate in their inbox-placement decisions. A 0.3% complaint
#    rate already lands us in spam folders; 1% gets the IP blocked.
#  - Bounce data lags (minutes). Complaint data is near real-time —
#    user clicks "spam", provider mails us within the hour.
#  - A single member's bad habits poison the shared IP reputation
#    for every other member. Fast auto-suspend protects the commons.
#
# Thresholds are intentionally strict. If they turn out to be too tight
# we'll see appeals and can loosen them; if they're too loose we'll see
# deliverability drop for other members before we ever notice.

Import(rules=['models/relay.sml'])

# Any abuse-category complaint from a major provider. "fraud" counts too
# (phishing reports) because the remediation is the same — stop sending.
AbuseComplaint = Rule(
    when_all=[
        EventType == 'complaint_received',
        FeedbackType in ['abuse', 'fraud']
    ],
    description='ARF abuse/fraud complaint received'
)

# not-spam reports are positive signal; we track them but don't act.
# Labeling here means "the user explicitly rescued this from spam",
# which is useful evidence if the same sender later catches complaints.
NotSpamSignal = Rule(
    when_all=[
        EventType == 'complaint_received',
        FeedbackType == 'not-spam'
    ],
    description='Recipient explicitly rescued message from spam'
)

# Any abuse complaint → label the sender. The label is an entity-level
# counter: Osprey will stack reasons on the label, and downstream rules
# (or the admin UI) can query it to see complaint history.
#
# Gmail-specific weighting was tried here but the SML stdlib doesn't
# expose a string-contains primitive we can call on a plain entity
# field. Provider weighting is therefore not implemented; every provider's
# complaint currently hits the same label.
WhenRules(
    rules_any=[AbuseComplaint],
    then=[
        LabelAdd(entity=SenderDID, label='complaint_received'),
    ]
)

# Track the reporting domain. If we see clustered complaints from one
# provider, it's a signal to check our setup for that provider
# (SPF/DKIM alignment, list authentication, etc.).
WhenRules(
    rules_any=[AbuseComplaint],
    then=[
        LabelAdd(entity=RecipientDomain, label='complaints_from_domain',
                 expires_after=TimeDelta(days=7)),
    ]
)

# not-spam reports get a separate label the UI can surface as positive
# evidence during member review.
WhenRules(
    rules_any=[NotSpamSignal],
    then=[
        LabelAdd(entity=SenderDID, label='not_spam_rescue',
                 expires_after=TimeDelta(days=90)),
    ]
)
