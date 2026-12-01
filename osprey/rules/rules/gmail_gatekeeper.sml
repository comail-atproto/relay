# Gmail is the single most important ISP for reputation.
# A hard bounce at Gmail is a much bigger signal than a hard bounce at
# some random corporate MX — Gmail's decisions ripple through Google
# Workspace, which is a huge fraction of all professional email.
#
# These rules separate Gmail signals so they're auditable + actionable
# independently of aggregate bounce metrics.

Import(rules=['models/relay.sml'])

# Helper: a hard bounce at Gmail / Google Workspace.
GmailHardBounce = Rule(
    when_all=[
        EventType == 'delivery_result',
        DeliveryStatus == 'bounced',
        SMTPCode != None,
        SMTPCode >= 500,
        RecipientDomain != None,
        StringEndsWith(s=RecipientDomain, end='gmail.com'),
    ],
    description='Hard bounce from gmail.com — reputation signal'
)

# Google Workspace hosted domains present their MX as aspmx.l.google.com
# and behave identically to gmail.com for reputation. For us this would
# be things like terpmail.umd.edu or any of thousands of consumer Workspace
# tenants. We don't get the ISP name at the event level — only the
# recipient domain — so we catch this via generalized Google MX patterns
# at a later expansion. For now, gmail.com alone is the MVP.

WhenRules(
    rules_any=[GmailHardBounce],
    then=[
        LabelAdd(entity=SenderDID, label='gmail_hard_bounce', expires_after=TimeDelta(days=30)),
        # Also label the destination so we can see ISP-wide trends.
        LabelAdd(entity=RecipientDomain, label='rejected_our_mail', expires_after=TimeDelta(days=7)),
    ],
)

# Successful Gmail delivery is itself a positive signal for a brand-new
# domain. Label the FIRST successful Gmail delivery for each sender.
# This lets the ops UI celebrate milestones + the trusted_sender rule
# later compose this into a broader trust signal.
GmailDeliverySuccess = Rule(
    when_all=[
        EventType == 'delivery_result',
        DeliveryStatus == 'sent',
        SMTPCode == 250,
        RecipientDomain != None,
        StringEndsWith(s=RecipientDomain, end='gmail.com'),
    ],
    description='Successful delivery to gmail.com'
)

WhenRules(
    rules_any=[GmailDeliverySuccess],
    then=[
        LabelAdd(entity=SenderDID, label='gmail_delivered', expires_after=TimeDelta(days=30)),
    ],
)
