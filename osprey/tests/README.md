# SML rule regression tests

Regression harness for the SML rules under `../rules/`. Runs fixtures
through a live Osprey worker (via a slim Kafka + Postgres stack) and
asserts on the emitted labels + verdicts.

## Why this exists

Changing `bulk_extreme.sml`'s threshold can prevent `warming.sml`'s
label from firing. The fixtures check expected labels and verdicts
so changes to how the rules interact fail before release.

## Running locally

From the repository root, set a unique Compose project and image tag, then run the locked-source worker and fixture steps used by CI:

```bash
export SML_COMPOSE_PROJECT="osprey-local-$USER"
export OSPREY_WORKER_IMAGE="comail/osprey-worker-ci:local"
source_dir="${TMPDIR:-/tmp}/comail-osprey-source"

scripts/fetch-osprey-release-docker "$source_dir"
docker build --platform linux/amd64 --tag "$OSPREY_WORKER_IMAGE" \
  --file "$source_dir/osprey_worker/Dockerfile" "$source_dir"
scripts/prepare-sml-rules-ci
scripts/docker-compose-ci -f osprey/tests/docker-compose.test.yml \
  -p "$SML_COMPOSE_PROJECT" up -d
```

Wait for the worker to consume events before running fixtures:

```bash
scripts/docker-compose-ci -f osprey/tests/docker-compose.test.yml \
  -p "$SML_COMPOSE_PROJECT" logs -f osprey-worker
scripts/run-sml-harness-ci
```

Stop the stack when finished:

```bash
scripts/docker-compose-ci -f osprey/tests/docker-compose.test.yml \
  -p "$SML_COMPOSE_PROJECT" down -v
docker image rm "$OSPREY_WORKER_IMAGE"
```

The source fetcher verifies the stock source revision and file hashes in
`osprey/source-lock.json`, then fetches the separately pinned Osprey owner
commit, verifies its Kafka dependency patch, and checks the effective hashes
of `pyproject.toml` and `uv.lock`. Validation and image building use the same
verified source tree. In CI, dependency validation, source fetching and image
building use the disposable guest's network for downloads. The temporary
`uv` fetch container uses that same route; fixture services keep their Compose
bridge. The behavior harness builds the locked upstream worker with its
production Dockerfile and tests it with the local rules. Helper scripts use
digest-pinned public images for Compose compatibility, rule staging and the
Python harness.

## Fixture layout

```
fixtures/<scenario>/
├── input.json    a single relay event envelope
└── expect.yaml   labels_applied / labels_forbidden / verdicts / verdicts_forbidden
```

`input.json` is the exact payload that gets published to
`osprey.actions_input`. The harness replaces `action_id` with a unique
value per run so parallel invocations don't cross-match.

`expect.yaml` shape:

```yaml
description: free-text explanation
labels_applied:
  - SenderDID/<label>/1         # must appear in __entity_label_mutations
labels_forbidden:
  - SenderDID/<label>/1         # must NOT appear
verdicts:
  - reject                      # must appear in __verdicts
verdicts_forbidden:
  - reject                      # must NOT appear
```

All four fields are optional. Empty fixtures test nothing; at minimum
declare one `labels_applied` or `verdicts` entry.

## Adding a scenario

1. Pick a representative event shape from an existing fixture or the
   Relay event producer and consumer tests.
2. Drop it into a new `fixtures/<name>/input.json`.
3. Read the SML rule you expect to fire. Write `expect.yaml` asserting
   on the labels and verdicts.
4. Run `scripts/run-sml-harness-ci` from the repository root and
   check that the scenario passes.
5. Commit. The Relay `osprey` CI job validates rules and runs the behavior fixtures.

## Common pitfalls

- **"no execution_result with action_id=... within Ns"** usually
  means the worker isn't consuming yet. Watch it with
  `scripts/docker-compose-ci -f osprey/tests/docker-compose.test.yml -p
  "$SML_COMPOSE_PROJECT" logs osprey-worker`. Bump
  `--timeout` if the worker is slow on your machine.
- **Rules that require history:** velocity and bounce-rate rules
  read pre-computed fields (`sends_last_hour`, `bounce_rate`) that
  the relay stamps on outgoing events. The harness does *not* run
  the relay, so those counters are whatever you put in the fixture
  JSON. Set them explicitly.
- **Label shape mismatch:** mutations are stringified as
  `<Entity>/<label>/<value>`, where the integer value is `1` for a
  `LabelAdd`. Case matters. Entity must match
  the relay.sml definitions (`SenderDID`, `SenderDomain`,
  `RecipientDomain`).
- **Host-port conflicts:** docker-compose.test.yml uses offset ports
  (Kafka 19092, Postgres 15433). Stop another stack using either port
  before starting this one.

## What this doesn't cover

- Rule compilation errors: the Relay `osprey` CI job checks those
  before running the behavior fixtures.
- Velocity counters crossing event boundaries (the harness is
  one-event-per-scenario by design; add more scenarios if you need
  sequence coverage).
- The OspreyEnforcer-side policy derivation in the relay — that's
  covered by `pkg/relay/ospreyenforce_test.go` with a pure
  `policyFromLabels` harness.
