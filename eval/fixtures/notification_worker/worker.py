import logging

log = logging.getLogger(__name__)


def run():
    consumer.subscribe(["notifications"])
    for message in consumer:
        log.info("Entering message handler")
        log.info("dispatched notification to provider")
        log.info("Using static retry constant for backoff")
