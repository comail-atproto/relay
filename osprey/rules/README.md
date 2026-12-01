# comail SML Rules

SML rules consumed by the Osprey worker to evaluate relay events and
apply labels to senders. Entry point: `main.sml`. Per-rule logic under
`rules/*.sml`, keyed on `EventType`. The action-scoped files under
`actions/*.sml` exist so the Osprey UI's validator discovers the action
names — the real rule logic lives in `rules/`.

Label declarations live in `../config/labels.yaml`.

## Layout

```
main.sml                  entry — Import models, Require every rule file
models/relay.sml          entity + field definitions the rules read
rules/<rule>.sml          one rule per file, keyed on EventType
actions/<action>.sml      one-liners per action so the UI enumerates them
```

## Shadow mode (observe before enforce)

High-impact rules (anything that auto-suspends, skips warming, or
halves a member's rate) should land in **shadow mode** first. Run
observation-only for a bake-in period; promote to enforce once the
observed verdicts look right.

The convention is purely at the label level:

1. A rule in shadow mode emits `shadow:<label>` instead of its real
   label. Example: a new suspension rule applies
   `shadow:auto_suspended` instead of `auto_suspended`.
2. The relay's `policyFromLabels` (`pkg/relay/ospreyenforce.go`)
   ignores anything with the `shadow:` prefix — see
   `relay.IsShadowLabel`. A shadow label therefore has **no effect on
   sending policy**.
3. Shadow verdicts remain in `relay_events.labels_applied` and are
   available in the Relay administration interface for review.
4. Once the behavior is approved, remove the `shadow:` prefix from
   the rule label and its declaration. No engine or configuration
   change is needed.

### Authoring a shadow rule

In the rule file, replace the enforcing label add with the shadow
variant. For example, to shadow a new bounce-rate suspension rule:

```python
# rules/bounce_aggressive.sml  (shadow)
when(EventType == 'bounce_received') {
    if (SenderDID.bounce_rate_24h > 0.10) {
        LabelAdd(SenderDID, 'shadow:auto_suspended')
    }
}
```

Declare the shadow label in `../config/labels.yaml` alongside its
real counterpart — label declarations are checked at validate time.

Promote by deleting the `shadow:` prefix in the `LabelAdd` call and
in the labels.yaml declaration. A single-line diff keeps the
before/after easy to eyeball.

### Reviewing shadow verdicts

- The Relay administration interface filters events whose
  `labels_applied` contains a `shadow:` label.
- The event store can be queried directly with
  `SELECT * FROM relay_events WHERE labels_applied LIKE '%/shadow:%'`.
- `relay.IsShadowLabel(label)` is the Go helper used by tests and
  administration code.

### When *not* to shadow

- Label changes that are pure refactors (renaming, splitting existing
  rules) don't need shadow mode.
- Rules that only add observational labels (no policy effect) don't
  need shadow mode — those are already harmless.
- Anti-abuse rules where delaying enforcement costs more than a
  false positive — judgment call; flag in the PR description.
