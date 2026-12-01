# Sub-hour velocity detection
#
# Hourly counters are too coarse: a compromised account can fire 500
# sends in 90 seconds and not trip an hourly threshold until the
# window rolls over. These rules catch that case using the
# sends_last_minute + sends_last_5_minutes counters embedded in each
# relay_attempt event by the relay.
#
# Thresholds are aggressive because legitimate transactional mail
# doesn't burst at sub-minute scale — if it does, the sender needs a
# larger relay or a dedicated IP anyway.

Import(rules=['models/relay.sml'])

# Single-minute burst — 20+ sends in 60 seconds from any sender. A real
# automated system sending transactional mail at this rate is either
# in a legitimate spike (flag for review) or compromised.
SubMinuteBurst = Rule(
    when_all=[
        EventType == 'relay_attempt',
        SendsLastMinute != None,
        SendsLastMinute >= 20,
    ],
    description='>= 20 sends in the last 60 seconds'
)

WhenRules(
    rules_any=[SubMinuteBurst],
    then=[
        LabelAdd(entity=SenderDID, label='subminute_burst', expires_after=TimeDelta(hours=1)),
    ],
)

# Five-minute spike — 80+ in 5 min AND member is in warming period.
# For warming-period members this is a strong compromise signal; they
# shouldn't be anywhere near this rate in their first 7 days.
FiveMinWarmingSpike = Rule(
    when_all=[
        EventType == 'relay_attempt',
        MemberAgeDays != None,
        MemberAgeDays < 7,
        SendsLast5Minutes != None,
        SendsLast5Minutes >= 80,
    ],
    description='Warming-period member sustained burst > 80 in 5 minutes'
)

WhenRules(
    rules_any=[FiveMinWarmingSpike],
    then=[
        # Sharper label than burst_warming — this is >8x the hourly
        # rate (80 in 5min = 960/hr pro-rata) for a sender who should
        # be at double-digit-per-hour volume.
        LabelAdd(entity=SenderDID, label='auto_suspended'),
        DeclareVerdict(verdict='reject'),
    ],
)
