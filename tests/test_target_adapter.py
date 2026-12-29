"""Unit tests for the RAVEN TargetAdapter interface and EchoAdapter."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import math
import unittest

from targets import (
    Capability,
    EchoAdapter,
    Observation,
    TargetAdapter,
    TargetDescription,
)


class TestTargetAdapterContract(unittest.TestCase):
    """Tests covering abstract base class enforcement and EchoAdapter behavior."""

    def test_echo_adapter_instantiation_and_inheritance(self) -> None:
        adapter = EchoAdapter()
        self.assertIsInstance(adapter, TargetAdapter)
        self.assertIsInstance(adapter, EchoAdapter)
        self.assertTrue(issubclass(EchoAdapter, TargetAdapter))

    def test_echo_adapter_discover_returns_observations(self) -> None:
        adapter = EchoAdapter(target_id="demo", facts={"status": "ok", "count": 2})
        observations = adapter.discover()

        self.assertIsInstance(observations, list)
        self.assertEqual(len(observations), 3)
        for obs in observations:
            self.assertIsInstance(obs, Observation)
            self.assertIsInstance(obs.type, str)
            self.assertTrue(obs.type.strip())
            self.assertEqual(obs.source, EchoAdapter.SOURCE)
            self.assertEqual(obs.confidence, 1.0)

        self.assertEqual(
            [(obs.type, obs.value) for obs in observations],
            [
                ("echo.target_id", "demo"),
                ("echo.count", 2),
                ("echo.status", "ok"),
            ],
        )

    def test_echo_adapter_describe_returns_immutable_target_description(self) -> None:
        adapter = EchoAdapter()
        description = adapter.describe()

        self.assertIsInstance(description, TargetDescription)
        self.assertEqual(description.target_type, "echo")
        self.assertIsInstance(description.capabilities, tuple)
        self.assertEqual(len(description.capabilities), 1)

        capability = description.capabilities[0]
        self.assertIsInstance(capability, Capability)
        self.assertEqual(capability.name, "read_in_memory_facts")
        self.assertTrue(capability.description.strip())

        # TargetDescription and its capability tuple must be genuinely immutable.
        self.assertIsInstance(hash(description), int)
        with self.assertRaises(FrozenInstanceError):
            description.target_type = "other"  # type: ignore[misc]
        with self.assertRaises(TypeError):
            description.capabilities[0] = capability  # type: ignore[index]
        with self.assertRaises(AttributeError):
            description.capabilities.append(capability)  # type: ignore[attr-defined]

    def test_subclass_missing_describe_cannot_be_instantiated(self) -> None:
        class MissingDescribeAdapter(TargetAdapter):
            def discover(self) -> list[Observation]:
                return []

        with self.assertRaises(TypeError):
            MissingDescribeAdapter()  # type: ignore[abstract]

    def test_subclass_missing_discover_cannot_be_instantiated(self) -> None:
        class MissingDiscoverAdapter(TargetAdapter):
            def describe(self) -> TargetDescription:
                return TargetDescription(target_type="incomplete", capabilities=())

        with self.assertRaises(TypeError):
            MissingDiscoverAdapter()  # type: ignore[abstract]

    def test_echo_adapter_determinism_and_input_isolation(self) -> None:
        facts_a = {"b": [1, 2], "a": {"nested": True}}
        facts_b = {"a": {"nested": True}, "b": [1, 2]}

        adapter_a = EchoAdapter(target_id="det", facts=facts_a)
        adapter_b = EchoAdapter(target_id="det", facts=facts_b)

        # Mutating caller input after construction must not affect the adapter.
        facts_a["b"].append(99)
        facts_a["a"]["nested"] = False
        facts_a["c"] = "extra"

        first = adapter_a.discover()
        second = adapter_a.discover()
        other = adapter_b.discover()

        self.assertEqual(first, second)
        self.assertEqual(first, other)

    def test_echo_adapter_isolates_returned_nested_payloads(self) -> None:
        adapter = EchoAdapter(
            target_id="iso",
            facts={"items": [1, 2], "meta": {"tag": "v1"}},
        )
        first = adapter.discover()

        for obs in first:
            if isinstance(obs.value, list):
                obs.value.append(42)
            elif isinstance(obs.value, dict):
                obs.value["tag"] = "mutated"

        after_mutation = adapter.discover()
        self.assertEqual(
            [(obs.type, obs.value) for obs in after_mutation],
            [
                ("echo.target_id", "iso"),
                ("echo.items", [1, 2]),
                ("echo.meta", {"tag": "v1"}),
            ],
        )

    def test_echo_adapter_with_empty_facts_and_defaults(self) -> None:
        empty_adapter = EchoAdapter(target_id="empty", facts={})
        self.assertEqual(
            empty_adapter.discover(),
            [
                Observation(
                    type="echo.target_id",
                    value="empty",
                    source=EchoAdapter.SOURCE,
                    confidence=1.0,
                )
            ],
        )

        default_adapter = EchoAdapter()
        self.assertEqual(
            [(obs.type, obs.value) for obs in default_adapter.discover()],
            [
                ("echo.target_id", "echo-target"),
                ("echo.environment", "in-memory"),
                ("echo.status", "ready"),
            ],
        )


class TestDataModelValidation(unittest.TestCase):
    """Tests covering validation rules on Observation, Capability, and TargetDescription."""

    def test_observation_accepts_valid_edge_cases(self) -> None:
        for payload in (None, "", 0, False, [], {"k": "v"}):
            obs = Observation(type="test.payload", value=payload, source="unit_test")
            self.assertIsNone(obs.confidence)
            self.assertEqual(obs.value, payload)

        for raw_conf, expected in ((0, 0.0), (1, 1.0), (0.0, 0.0), (0.75, 0.75), (1.0, 1.0)):
            obs = Observation(
                type="test.score", value="ok", source="unit_test", confidence=raw_conf
            )
            self.assertIs(type(obs.confidence), float)
            self.assertEqual(obs.confidence, expected)

    def test_observation_rejects_invalid_fields(self) -> None:
        with self.assertRaises(ValueError):
            Observation(type="   ", value="x", source="s")
        with self.assertRaises(ValueError):
            Observation(type="t", value="x", source="")
        with self.assertRaises(TypeError):
            Observation(type=123, value="x", source="s")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            Observation(type="t", value="x", source=None)  # type: ignore[arg-type]

    def test_observation_rejects_invalid_confidence_values(self) -> None:
        for bad_type in (True, False, "0.5", [0.5]):
            with self.assertRaises(TypeError):
                Observation(
                    type="t", value="x", source="s", confidence=bad_type  # type: ignore[arg-type]
                )
        for bad_value in (-0.1, 1.1, math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                Observation(type="t", value="x", source="s", confidence=bad_value)

    def test_capability_rejects_invalid_fields(self) -> None:
        with self.assertRaises(ValueError):
            Capability(name="", description="desc")
        with self.assertRaises(ValueError):
            Capability(name="cap", description="   ")
        with self.assertRaises(TypeError):
            Capability(name=None, description="desc")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            Capability(name="cap", description=42)  # type: ignore[arg-type]

    def test_target_description_validates_type_and_capabilities(self) -> None:
        cap = Capability(name="read_facts", description="Read facts.")
        empty_desc = TargetDescription(target_type="minimal", capabilities=())
        self.assertEqual(empty_desc.capabilities, ())

        desc = TargetDescription(target_type="custom", capabilities=(cap,))
        self.assertEqual(desc.target_type, "custom")
        self.assertEqual(desc.capabilities, (cap,))

        with self.assertRaises(ValueError):
            TargetDescription(target_type=" ", capabilities=())
        with self.assertRaises(TypeError):
            TargetDescription(target_type=123, capabilities=())  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            TargetDescription(target_type="custom", capabilities=[cap])  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            TargetDescription(target_type="custom", capabilities="cap")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            TargetDescription(target_type="custom", capabilities=("not-a-cap",))  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            TargetDescription(
                target_type="custom",
                capabilities=(
                    Capability(name="dup", description="First."),
                    Capability(name="dup", description="Second."),
                ),
            )

    def test_echo_adapter_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            EchoAdapter(target_id="   ")
        with self.assertRaises(TypeError):
            EchoAdapter(target_id=123)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            EchoAdapter(facts=["not", "a", "mapping"])  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            EchoAdapter(facts={1: "bad-key"})  # type: ignore[dict-item]
        with self.assertRaises(ValueError):
            EchoAdapter(facts={"": "empty-key"})


if __name__ == "__main__":
    unittest.main()
