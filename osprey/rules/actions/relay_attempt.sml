# action: relay_attempt
#
# SMTP submission accepted for delivery. The vast majority of rules fire
# on this action — velocity, bulk, spray, warming, reputation all key off
# relay_attempt. Those rules live in rules/*.sml and evaluate against
# every event regardless of type; this file exists primarily so the
# Osprey UI's event-stream action-name dropdown can enumerate our action
# vocabulary (get_known_action_names globs actions/*.sml stems).

Import(rules=['models/relay.sml'])
