# action: delivery_result
#
# Terminal delivery state emitted after an outbound message either got a
# 2xx ack or a 4xx/5xx bounce. Drives bounce-rate reputation
# (rules/bounce_reputation.sml) and Gmail-specific reputation
# (rules/gmail_gatekeeper.sml).

Import(rules=['models/relay.sml'])
