# action: relay_rejected
#
# SMTP submission rejected at the relay (auth failure, rate limit,
# label-denial, suspension). The rejection-reason rules in
# rules/probing.sml and rules/rate_limits.sml fire against these.

Import(rules=['models/relay.sml'])
