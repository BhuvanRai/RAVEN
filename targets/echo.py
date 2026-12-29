"""Deterministic in-memory proof-of-concept implementation of TargetAdapter."""

from __future__ import annotations

from collections.abc import Mapping
import copy
from typing import Any

from .adapter import Capability, Observation, TargetAdapter, TargetDescription

_DEFAULT_FACTS: dict[str, Any] = {
    "environment": "in-memory",
    "status": "ready",
}

_ECHO_CAPABILITIES: tuple[Capability, ...] = (
    Capability(
        name="read_in_memory_facts",
        description="Read facts from the simulated in-memory target snapshot.",
    ),
)


class EchoAdapter(TargetAdapter):
    """Concrete ``TargetAdapter`` backed by a fake in-memory target.

    ``EchoAdapter`` performs no network calls, filesystem access, or external
    side effects. It exists only to verify and demonstrate the ``TargetAdapter``
    contract.
    """

    TARGET_TYPE: str = "echo"
    SOURCE: str = "echo_adapter"

    def __init__(
        self,
        target_id: str = "echo-target",
        facts: Mapping[str, Any] | None = None,
    ) -> None:
        """Initialize an in-memory echo target.

        Args:
            target_id: Identifier for the simulated target.
            facts: Optional mapping of string fact names to deepcopy-compatible
                values. When omitted, a fixed default snapshot is used.
        """
        if not isinstance(target_id, str):
            raise TypeError(f"target_id must be a str, got {type(target_id).__name__}.")
        if not target_id.strip():
            raise ValueError("target_id must be a non-empty string.")

        raw_facts = _DEFAULT_FACTS if facts is None else facts
        if not isinstance(raw_facts, Mapping):
            raise TypeError(
                f"facts must be a Mapping or None, got {type(raw_facts).__name__}."
            )

        snapshot: list[tuple[str, Any]] = []
        for key, value in raw_facts.items():
            if not isinstance(key, str):
                raise TypeError(
                    f"EchoAdapter fact keys must be str, got {type(key).__name__}."
                )
            if not key.strip():
                raise ValueError("EchoAdapter fact keys must be non-empty strings.")
            snapshot.append((key, copy.deepcopy(value)))

        # Sort by key so repeated calls remain deterministic regardless of input order.
        snapshot.sort(key=lambda item: item[0])

        self._target_id: str = target_id
        self._facts: tuple[tuple[str, Any], ...] = tuple(snapshot)

    def discover(self) -> list[Observation]:
        """Return deterministic observations from the in-memory snapshot."""
        observations = [
            Observation(
                type="echo.target_id",
                value=self._target_id,
                source=self.SOURCE,
                confidence=1.0,
            )
        ]
        for key, value in self._facts:
            observations.append(
                Observation(
                    type=f"echo.{key}",
                    value=copy.deepcopy(value),
                    source=self.SOURCE,
                    confidence=1.0,
                )
            )
        return observations

    def describe(self) -> TargetDescription:
        """Return the ``echo`` target type and supported capabilities."""
        return TargetDescription(
            target_type=self.TARGET_TYPE,
            capabilities=_ECHO_CAPABILITIES,
        )
