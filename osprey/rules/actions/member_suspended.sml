# action: member_suspended
#
# Emitted by the relay when an auto-suspend trigger fires (bounce rate,
# complaint threshold, operator action). Terminal audit event — no new
# rules key off this, but keeping the declaration so the UI's event
# stream dropdown lists suspensions distinctly from relay_rejected.

Import(rules=['models/relay.sml'])
