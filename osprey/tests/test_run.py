import unittest
from unittest import mock

from run import _compare, _result_matches, _wait_for_assignment, _warm_up_worker


class ResultContractTests(unittest.TestCase):
    def test_current_flat_result(self) -> None:
        result = {
            "__action_id": 42,
            "__entity_label_mutations": ["SenderDID/test/1"],
            "__verdicts": ["reject"],
        }

        self.assertTrue(_result_matches(result, 42))
        self.assertEqual(
            _compare(
                result,
                {"labels_applied": ["SenderDID/test/1"], "verdicts": ["reject"]},
            ),
            (True, []),
        )

    def test_legacy_nested_result(self) -> None:
        result = {
            "data": {
                "action_id": 43,
                "__entity_label_mutations": ["SenderDID/legacy/1"],
                "__verdicts": [],
            }
        }

        self.assertTrue(_result_matches(result, 43))
        self.assertEqual(
            _compare(result, {"labels_applied": ["SenderDID/legacy/1"]}),
            (True, []),
        )

    def test_mismatched_action_id_does_not_correlate(self) -> None:
        self.assertFalse(_result_matches({"__action_id": 44}, 45))

    def test_waits_for_consumer_assignment(self) -> None:
        class DelayedConsumer:
            polls = 0

            def poll(self, timeout_ms: int) -> None:
                self.polls += 1

            def assignment(self) -> set[str]:
                return {"partition-0"} if self.polls >= 2 else set()

        consumer = DelayedConsumer()
        self.assertTrue(_wait_for_assignment(consumer, timeout=0.1))  # type: ignore[arg-type]
        self.assertEqual(consumer.polls, 2)


class WorkerWarmupTests(unittest.TestCase):
    def test_retries_with_new_action_id_until_worker_returns_result(self) -> None:
        class Clock:
            now = 0.0

        clock = Clock()

        class Producer:
            sent = []

            def send(self, topic: str, value: dict) -> "Producer":
                self.sent.append(value.copy())
                return self

            def get(self, timeout: int) -> None:
                pass

        producer = Producer()

        class Consumer:
            def assignment(self) -> set[str]:
                return {"partition-0"}

            def poll(self, timeout_ms: int) -> dict:
                clock.now += timeout_ms / 1000
                if len(producer.sent) < 2:
                    return {}
                class Message:
                    value = {"__action_id": producer.sent[-1]["data"]["action_id"]}

                return {"partition-0": [Message()]}

            def close(self) -> None:
                pass

        with mock.patch("run.time.monotonic", lambda: clock.now):
            self.assertTrue(
                _warm_up_worker(
                    {"data": {"action_id": 3, "nested": {"kept": True}}},
                    producer,  # type: ignore[arg-type]
                    Consumer(),  # type: ignore[arg-type]
                    timeout=10,
                    retry_interval=2,
                )
            )

        self.assertEqual(len(producer.sent), 2)
        self.assertNotEqual(
            producer.sent[0]["data"]["action_id"], producer.sent[1]["data"]["action_id"]
        )
        self.assertEqual(producer.sent[0]["data"]["nested"], {"kept": True})


if __name__ == "__main__":
    unittest.main()
