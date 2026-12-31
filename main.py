"""Application entrypoint for RAVEN."""

from __future__ import annotations

from config import LOG_FORMAT, Settings, configure_logging


def main() -> Settings:
    """Initialize configuration and logging, then start RAVEN."""
    settings = Settings()
    logger = configure_logging(settings.log_level)
    logger.info("RAVEN started (log_level=%s)", settings.log_level)
    return settings


if __name__ == "__main__":
    main()
