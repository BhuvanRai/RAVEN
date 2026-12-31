"""Unit tests for centralized configuration and logging."""

from __future__ import annotations

import logging
import os
import unittest
from unittest.mock import patch

import config
import main


class TestSettings(unittest.TestCase):
    """Tests for the Settings dataclass and environment loading."""

    def test_defaults_without_env_vars(self) -> None:
        clean_env = {
            key: value
            for key, value in os.environ.items()
            if key not in {"LOG_LEVEL", "DATABASE_URL", "REDIS_URL", "TOOL_TIMEOUT"}
        }
        with patch.dict(os.environ, clean_env, clear=True):
            settings = config.Settings()

        self.assertEqual(settings.log_level, config.DEFAULT_LOG_LEVEL)
        self.assertEqual(settings.database_url, config.DEFAULT_DATABASE_URL)
        self.assertEqual(settings.redis_url, config.DEFAULT_REDIS_URL)
        self.assertEqual(settings.tool_timeout, config.DEFAULT_TOOL_TIMEOUT)

    def test_reads_from_environment_variables(self) -> None:
        env = {
            "LOG_LEVEL": "debug",
            "DATABASE_URL": "postgresql://localhost:5432/raven",
            "REDIS_URL": "redis://localhost:6380/1",
            "TOOL_TIMEOUT": "45.5",
        }
        with patch.dict(os.environ, env, clear=False):
            settings = config.Settings()

        self.assertEqual(settings.log_level, "DEBUG")
        self.assertEqual(settings.database_url, "postgresql://localhost:5432/raven")
        self.assertEqual(settings.redis_url, "redis://localhost:6380/1")
        self.assertEqual(settings.tool_timeout, 45.5)

    def test_invalid_log_level_raises(self) -> None:
        with self.assertRaises(ValueError):
            config.Settings(log_level="VERBOSE")

    def test_invalid_tool_timeout_raises(self) -> None:
        with self.assertRaises(ValueError):
            config.Settings(tool_timeout=0)
        with self.assertRaises(ValueError):
            config.Settings(tool_timeout=-5.0)
        with self.assertRaises(TypeError):
            config.Settings(tool_timeout=True)
        with patch.dict(os.environ, {"TOOL_TIMEOUT": "not-a-number"}, clear=False):
            with self.assertRaises(ValueError):
                config.Settings()


class TestLoggingAndMain(unittest.TestCase):
    """Tests for centralized logging configuration and main entrypoint."""

    def test_configure_logging_sets_root_level(self) -> None:
        logger = config.configure_logging("warning")
        self.assertEqual(logger.name, "raven")
        self.assertEqual(logging.getLogger().level, logging.WARNING)

    def test_main_initializes_settings_and_logging(self) -> None:
        with patch.dict(os.environ, {"LOG_LEVEL": "DEBUG"}, clear=False):
            settings = main.main()

        self.assertEqual(settings.log_level, "DEBUG")
        self.assertEqual(logging.getLogger().level, logging.DEBUG)


if __name__ == "__main__":
    unittest.main()
