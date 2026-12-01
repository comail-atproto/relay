#!/usr/bin/env python3
"""Run SML rule-regression fixtures against a live Osprey worker.

For each scenario under fixtures/<name>/:
  - Publish input.json to osprey.actions_input
  - Consume osprey.execution_results until the matching result arrives
    (matched by action_id), up to a per-scenario timeout
  - Compare against expect.yaml — required labels/verdicts must all
    appear; forbidden ones must not

Exit 0 iff every scenario passes. Exit 1 with a diff per failure.

Assumes the stack in docker-compose.test.yml is already running:
    docker compose -f osprey/tests/docker-compose.test.yml -p osprey-test up -d
"""
from __future__ import annotations

import argparse
import copy
import json
import pathlib
import sys
import time
import uuid

import yaml
from kafka import KafkaConsumer, KafkaProducer

INPUT_TOPIC = "osprey.actions_input"
OUTPUT_TOPIC = "osprey.execution_results"
DEFAULT_BROKER = "localhost:19092"
DEFAULT_TIMEOUT = 20  # seconds per scenario — worker cold-start after compose up can be slow
WARMUP_TIMEOUT = 60
WARMUP_RETRY_INTERVAL = 3


def load_fixtures(root: pathlib.Path) -> list[tuple[str, dict, dict]]:
    scenarios = []
    for d in sorted(root.iterdir()):
        if not d.is_dir():
            continue
        input_path = d / "input.json"
        expect_path = d / "expect.yaml"
        if not input_path.exists() or not expect_path.exists():
            print(f"skip {d.name}: missing input.json or expect.yaml", file=sys.stderr)
            continue
        with input_path.open() as f:
            event = json.load(f)
        with expect_path.open() as f:
            expect = yaml.safe_load(f)
        scenarios.append((d.name, event, expect))
    return scenarios


def run_scenario(
    name: str,
    event: dict,
    expect: dict,
    producer: KafkaProducer,
    broker: str,
    timeout: int,
) -> tuple[bool, list[str]]:
    """Publish event, wait for matching execution_result, assert expectations."""
    # The worker parses action IDs as signed integers. Keep the correlation ID
    # unique while staying inside the positive int64 range used in production.
    action_id = (uuid.uuid4().int % ((1 << 63) - 1)) + 1
    event["data"]["action_id"] = action_id

    group_id = f"sml-test-runner-{uuid.uuid4().hex[:8]}"
    consumer = KafkaConsumer(
        OUTPUT_TOPIC,
        bootstrap_servers=broker,
        group_id=group_id,
        auto_offset_reset="earliest",
        consumer_timeout_ms=int(timeout * 1000),
        value_deserializer=lambda v: json.loads(v.decode()),
    )
    # Claim and initialize partitions BEFORE publishing. A single short poll
    # is not sufficient for a new Kafka group and can initialize `latest`
    # after the result has already been emitted. Exact action-ID filtering
    # makes replaying earlier records safe.
    if not _wait_for_assignment(consumer, timeout=10):
        consumer.close()
        return False, ["output consumer did not receive a partition assignment within 10s"]

    producer.send(INPUT_TOPIC, value=event).get(timeout=5)

    deadline = time.time() + timeout
    actual = None
    while time.time() < deadline:
        records = consumer.poll(timeout_ms=1000)
        for _tp, msgs in records.items():
            for msg in msgs:
                if _result_matches(msg.value, action_id):
                    actual = msg.value
                    break
            if actual:
                break
        if actual:
            break

    consumer.close()

    if actual is None:
        return False, [f"timeout: no execution_result with action_id={action_id} within {timeout}s"]

    return _compare(actual, expect)


def _wait_for_assignment(consumer: KafkaConsumer, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        consumer.poll(timeout_ms=250)
        if consumer.assignment():
            return True
    return False


def _warm_up_worker(
    event: dict,
    producer: KafkaProducer,
    consumer: KafkaConsumer,
    timeout: float = WARMUP_TIMEOUT,
    retry_interval: float = WARMUP_RETRY_INTERVAL,
) -> bool:
    """Send a fixture-shaped event until the worker returns its result."""
    deadline = time.monotonic() + timeout
    if not _wait_for_assignment(consumer, timeout=min(10, timeout)):
        return False

    pending_ids: set[int] = set()
    next_send = 0.0
    while time.monotonic() < deadline:
        now = time.monotonic()
        if not pending_ids or now >= next_send:
            action_id = (uuid.uuid4().int % ((1 << 63) - 1)) + 1
            warmup_event = copy.deepcopy(event)
            warmup_event["data"]["action_id"] = action_id
            payload = warmup_event["data"].get("data")
            if isinstance(payload, dict):
                warmup_id = uuid.uuid4().hex[:24]
                if "sender_did" in payload:
                    payload["sender_did"] = f"did:plc:{warmup_id}"
                if "sender_domain" in payload:
                    payload["sender_domain"] = f"warmup-{warmup_id}.test"
                if "recipient_domain" in payload:
                    payload["recipient_domain"] = f"warmup-{warmup_id}.test"
            producer.send(INPUT_TOPIC, value=warmup_event).get(timeout=5)
            pending_ids.add(action_id)
            next_send = time.monotonic() + retry_interval

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        records = consumer.poll(timeout_ms=max(1, min(1000, int(remaining * 1000))))
        for messages in records.values():
            for message in messages:
                result = message.value
                if any(_result_matches(result, action_id) for action_id in pending_ids):
                    return True
    return False


def _result_matches(result: dict, action_id: int) -> bool:
    """Extract the action_id from an execution_result envelope."""
    data = _result_payload(result)
    return data.get("__action_id", data.get("action_id")) == action_id


def _result_payload(result: dict) -> dict:
    """Return rule output from the current flat or legacy nested format."""
    data = result.get("data")
    return data if isinstance(data, dict) else result


def _compare(actual: dict, expect: dict) -> tuple[bool, list[str]]:
    """Check required labels/verdicts are present and forbidden are absent."""
    data = _result_payload(actual)
    applied = set(data.get("__entity_label_mutations", []) or [])
    verdicts = set(data.get("__verdicts", []) or [])

    errors: list[str] = []

    for needed in expect.get("labels_applied") or []:
        if needed not in applied:
            errors.append(f"missing label: expected {needed!r}, got {sorted(applied)}")
    for forbidden in expect.get("labels_forbidden") or []:
        if forbidden in applied:
            errors.append(f"forbidden label fired: {forbidden!r}")
    for needed in expect.get("verdicts") or []:
        if needed not in verdicts:
            errors.append(f"missing verdict: expected {needed!r}, got {sorted(verdicts)}")
    for forbidden in expect.get("verdicts_forbidden") or []:
        if forbidden in verdicts:
            errors.append(f"forbidden verdict fired: {forbidden!r}")

    return (not errors), errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--broker", default=DEFAULT_BROKER, help="Kafka bootstrap server (default: %(default)s)")
    parser.add_argument(
        "--fixtures",
        type=pathlib.Path,
        default=pathlib.Path(__file__).parent / "fixtures",
        help="Fixtures directory (default: ./fixtures)",
    )
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Per-scenario timeout seconds")
    parser.add_argument("--broker-wait", type=int, default=60, help="Seconds to wait for broker on startup")
    args = parser.parse_args()

    scenarios = load_fixtures(args.fixtures)
    if not scenarios:
        print(f"no scenarios under {args.fixtures}", file=sys.stderr)
        return 1

    print(f"Running {len(scenarios)} scenario(s) against {args.broker}", flush=True)
    producer = KafkaProducer(
        bootstrap_servers=args.broker,
        bootstrap_timeout_ms=args.broker_wait * 1000,
        value_serializer=lambda v: json.dumps(v).encode(),
        acks="all",
    )

    # The worker can log that it subscribed before Kafka assigns its input
    # partition. Keep retrying a harmless fixture-shaped event until it proves
    # it can consume and emit a result.
    warmup_consumer = KafkaConsumer(
        OUTPUT_TOPIC,
        bootstrap_servers=args.broker,
        group_id=f"sml-test-warmup-{uuid.uuid4().hex[:8]}",
        auto_offset_reset="earliest",
        value_deserializer=lambda v: json.loads(v.decode()),
    )
    try:
        warmup_ok = _warm_up_worker(
            scenarios[0][1], producer, warmup_consumer
        )
    finally:
        warmup_consumer.close()
    if not warmup_ok:
        producer.close()
        print(f"worker did not return a warm-up result within {WARMUP_TIMEOUT}s", file=sys.stderr)
        return 1
    print("  worker ready", flush=True)

    failures = 0
    for name, event, expect in scenarios:
        t0 = time.time()
        ok, errs = run_scenario(name, event, expect, producer, args.broker, args.timeout)
        dt = time.time() - t0
        if ok:
            print(f"  PASS  {name}  ({dt:.1f}s)")
        else:
            failures += 1
            print(f"  FAIL  {name}  ({dt:.1f}s)")
            for e in errs:
                print(f"        {e}")

    producer.close()

    if failures:
        print(f"\n{failures} of {len(scenarios)} scenario(s) failed", flush=True)
        return 1
    print(f"\nall {len(scenarios)} scenarios passed", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
