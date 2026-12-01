# action: bounce_received
#
# Inbound bounce DSN processed by the port-25 listener. Separate from
# delivery_result because a DSN may arrive minutes-to-hours after the
# original outbound attempt. Feeds hard/soft bounce counters in
# rules/bounce_reputation.sml.

Import(rules=['models/relay.sml'])
