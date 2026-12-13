# this is made by Adam Iskandar @adamiiskandr
"""Ingestion worker: polls the durable ingestion_jobs table. Restartable; stale 'running' jobs are re-queued."""
import logging
import time
from sqlalchemy.orm import Session
from app.core.database import get_engine
from app.services import audit, retention
from app.services.health import beat
from app.services.ingestion.jobs import process_pending

log = logging.getLogger("alixer.worker")


def main(poll_seconds: float = 1.0) -> None:
    logging.basicConfig(level=logging.INFO, format='{"ts":"%(asctime)s","level":"%(levelname)s","svc":"worker","msg":"%(message)s"}')
    log.info("worker started")
    last_retention = time.monotonic()
    while True:
        try:
            with Session(get_engine()) as db:
                n = process_pending(db)
                beat(db, "worker", {"last_batch_jobs": n})
                if n:
                    log.info("processed %d job(s)", n)
                if time.monotonic() - last_retention > 86400:  # daily retention sweep
                    res = retention.run(db)
                    audit.record(db, "retention_run", None, "retention", None, **res)
                    last_retention = time.monotonic()
        except Exception as e:  # DB not ready, etc: keep running
            log.error("loop error: %s", type(e).__name__)
        time.sleep(poll_seconds)


if __name__ == "__main__":
    main()
