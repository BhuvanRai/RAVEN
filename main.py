import logging

from config import Settings

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def main():
    settings = Settings()
    logging.basicConfig(level=settings.log_level, format=LOG_FORMAT)
    logging.getLogger("raven").info("RAVEN started")


if __name__ == "__main__":
    main()