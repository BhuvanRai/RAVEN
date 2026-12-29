"""Core target adapter interface and shared data models for RAVEN."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import math
from typing import Any


def _validate_non_empty_str(field_name: str, value: object) -> None:
    """Validate that a field is a non-empty, non-whitespace string."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a str, got {type(value).__name__}.")
    if not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")


@dataclass(frozen=True)
class Observation:
    """A single fact discovered about a target.

    Attributes:
        type: Category or identifier describing the kind of observation
            (for example, ``"echo.status"`` or ``"http.header"``).
        value: Discovered information associated with the observation.
        source: Component or adapter that produced the observation.
        confidence: Optional confidence score in the closed interval ``[0.0, 1.0]``.
    """

    type: str
    value: Any
    source: str
    confidence: float | None = None

    def __post_init__(self) -> None:
        _validate_non_empty_str("Observation.type", self.type)
        _validate_non_empty_str("Observation.source", self.source)

        if self.confidence is not None:
            if isinstance(self.confidence, bool) or not isinstance(
                self.confidence, (int, float)
            ):
                raise TypeError(
                    "Observation.confidence must be a float, int, or None, "
                    f"got {type(self.confidence).__name__}."
                )
            confidence_float = float(self.confidence)
            if not math.isfinite(confidence_float) or not (0.0 <= confidence_float <= 1.0):
                raise ValueError(
                    "Observation.confidence must be a finite number between 0.0 and 1.0."
                )
            object.__setattr__(self, "confidence", confidence_float)


@dataclass(frozen=True)
class Capability:
    """Description of an operation supported by a target adapter.

    Attributes:
        name: Short capability identifier (for example, ``"discover"``).
        description: Human-readable explanation of what the capability supports.
    """

    name: str
    description: str

    def __post_init__(self) -> None:
        _validate_non_empty_str("Capability.name", self.name)
        _validate_non_empty_str("Capability.description", self.description)


@dataclass(frozen=True)
class TargetDescription:
    """Immutable metadata describing a target type and adapter capabilities.

    Attributes:
        target_type: Identifier for the kind of target (for example, ``"echo"``,
            ``"web"``, ``"network"``, ``"filesystem"``, or ``"repository"``).
        capabilities: Immutable tuple of unique capabilities supported by the adapter.
    """

    target_type: str
    capabilities: tuple[Capability, ...]

    def __post_init__(self) -> None:
        _validate_non_empty_str("TargetDescription.target_type", self.target_type)
        if not isinstance(self.capabilities, tuple):
            raise TypeError(
                "TargetDescription.capabilities must be a tuple of Capability instances, "
                f"got {type(self.capabilities).__name__}."
            )

        seen_names: set[str] = set()
        for capability in self.capabilities:
            if not isinstance(capability, Capability):
                raise TypeError(
                    "TargetDescription.capabilities entries must be Capability instances, "
                    f"got {type(capability).__name__}."
                )
            if capability.name in seen_names:
                raise ValueError(
                    f"Duplicate capability name in TargetDescription: {capability.name!r}."
                )
            seen_names.add(capability.name)


class TargetAdapter(ABC):
    """Abstract base interface that all RAVEN target adapters must implement.

    Concrete adapters encapsulate target-specific logic (for example, web apps,
    networks, filesystems, or source-code repositories) so the core system only
    depends on this shared contract.
    """

    @abstractmethod
    def discover(self) -> list[Observation]:
        """Inspect the target without modifying it and return observations.

        This method is currently synchronous across all adapters.

        Returns:
            A list of ``Observation`` instances representing facts discovered
            about the target.
        """

    @abstractmethod
    def describe(self) -> TargetDescription:
        """Describe the target type and the capabilities supported by this adapter.

        Returns:
            An immutable ``TargetDescription`` containing ``target_type`` and a
            tuple of ``Capability`` instances.
        """
