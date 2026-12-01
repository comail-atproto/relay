# action: complaint_received
#
# ARF feedback-report from Gmail / Yahoo / Microsoft. Attribution flows
# via X-Atmos-Member-Did in the reported message's Part 3 headers (see
# internal/relay/arf/parser.go). rules/complaints.sml handles labeling.

Import(rules=['models/relay.sml'])
