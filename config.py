"""Centralized configuration and logging setup for RAVEN."""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
import math
import os

DEFAULT_LOG_LEVEL = "INFO"
DEFAULT_DATABASE_URL = "sqlite:///./raven.db"
DEFAULT_REDIS_URL = "redis://localhost:6379/0"
DEFAULT_TOOL_TIMEOUT = 30.0

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
_VALID_LOG_LEVELS = frozenset({"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"})


def _get_env_str(name: str, default: str) -> str:
    """Read a non-empty string environment variable or return a default."""
    raw = os.getenv(name)
    if raw is None:
        return default
    stripped = raw.strip()
    return stripped if stripped else default


def _get_env_float(name: str, default: float) -> float:
    """Read a float environment variable or return a default."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a valid number, got {raw!r}.") from exc


def _validate_non_empty_str(field_name: str, value: object) -> str:
    """Validate that a configuration field is a non-empty string."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a str, got {type(value).__name__}.")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must be a non-empty string.")
    return stripped


@dataclass(frozen=True)
class Settings:
    """Immutable application settings loaded from environment variables."""

    log_level: str = field(
        default_factory=lambda: _get_env_str("LOG_LEVEL", DEFAULT_LOG_LEVEL).upper()
    )
    database_url: str = field(
        default_factory=lambda: _get_env_str("DATABASE_URL", DEFAULT_DATABASE_URL)
    )
    redis_url: str = field(
        default_factory=lambda: _get_env_str("REDIS_URL", DEFAULT_REDIS_URL)
    )
    tool_timeout: float = field(
        default_factory=lambda: _get_env_float("TOOL_TIMEOUT", DEFAULT_TOOL_TIMEOUT)
    )

    def __post_init__(self) -> None:
        normalized_level = _validate_non_empty_str("Settings.log_level", self.log_level).upper()
        if normalized_level not in _VALID_LOG_LEVELS:
            raise ValueError(
                f"Settings.log_level must be one of {sorted(_VALID_LOG_LEVELS)}, "
                f"got {self.log_level!r}."
            )
        object.__setattr__(self, "log_level", normalized_level)

        database_url = _validate_non_empty_str("Settings.database_url", self.database_url)
        object.__setattr__(self, "database_url", database_url)

        redis_url = _validate_non_empty_str("Settings.redis_url", self.redis_url)
        object.__setattr__(self, "redis_url", redis_url)

        if isinstance(self.tool_timeout, bool) or not isinstance(
            self.tool_timeout, (int, float)
        ):
            raise TypeError(
                "Settings.tool_timeout must be a float or int, "
                f"got {type(self.tool_timeout).__name__}."
            )
        timeout = float(self.tool_timeout)
        if not math.isfinite(timeout) or timeout <= 0.0:
            raise ValueError("Settings.tool_timeout must be a finite number greater than 0.")
        object.__setattr__(self, "tool_timeout", timeout)


def configure_logging(level: str = DEFAULT_LOG_LEVEL) -> logging.Logger:
    """Configure centralized application logging and return the root RAVEN logger."""
    normalized_level = _validate_non_empty_str("level", level).upper()
    if normalized_level not in _VALID_LOG_LEVELS:
        raise ValueError(
            f"level must be one of {sorted(_VALID_LOG_LEVELS)}, got {level!r}."
        )
    logging.basicConfig(level=normalized_level, format=LOG_FORMAT, force=True)
    return logging.getLogger("raven")
