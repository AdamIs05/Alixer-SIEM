# Ingestion job queue stored in the database: create, claim, process and retry jobs, then run detection on the new events.
import hashlib
import json
from datetime import timedelta
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models import IngestionJob, LogSource
from app.services.ingestion.pipeline import api_records, ingest, iter_records
from app.utils.time import aware, utcnow

STALE_AFTER = timedelta(minutes=10)
MAX_ATTEMPTS = 3


def create_job(db: Session, source: LogSource, method: str, payload: str, parser: str | None = None,
               filename: str | None = None, user_id=None) -> IngestionJob:
    job = IngestionJob(source_id=source.id, method=method, parser=parser or source.parser, filename=filename,
                       payload=payload, size_bytes=len(payload.encode()), created_by=user_id,
                       content_sha256=hashlib.sha256(payload.encode()).hexdigest())
    db.add(job)
    db.commit()
    return job


def process_job(db: Session, job: IngestionJob) -> None:
    from app.services.detection.engine import run_detection
    source = db.get(LogSource, job.source_id)
    job.status, job.started_at, job.attempts = "running", utcnow(), job.attempts + 1
    db.commit()
    try:
        if job.method == "rest":
            recs = api_records(json.loads(job.payload))
        else:  # file and syslog share the line-oriented path
            recs = iter_records(job.filename if job.method == "file" else None, job.payload)
        lo, hi = ingest(db, job, source, job.parser, recs, aware(job.created_at))
        job.status = "completed_with_errors" if job.error_count else "completed"
        if job.error_count:
            job.error_summary = f"{job.error_count} record(s) quarantined; see job errors"
        job.payload = None
        db.commit()
        if lo and hi:
            try:
                run_detection(db, lo, hi)
            except Exception as e:
                job.error_summary = ((job.error_summary or "") + f" detection failed: {type(e).__name__}").strip()
                db.commit()
    except Exception as e:
        db.rollback()
        job = db.get(IngestionJob, job.id)
        job.status = "failed" if job.attempts >= MAX_ATTEMPTS else "pending"
        job.error_summary = f"processing error: {type(e).__name__}"[:500]
        db.commit()
    finally:
        job = db.get(IngestionJob, job.id)
        if job.status in ("completed", "completed_with_errors", "failed"):
            job.finished_at = utcnow()
            db.commit()


def claim_next(db: Session) -> IngestionJob | None:
    cutoff = utcnow() - STALE_AFTER
    for j in db.scalars(select(IngestionJob).where(IngestionJob.status == "running")):
        if aware(j.started_at) < cutoff:  # worker died mid-job: make it restartable
            j.status = "pending" if j.attempts < MAX_ATTEMPTS else "failed"
    db.commit()
    return db.scalar(select(IngestionJob).where(IngestionJob.status == "pending")
                     .order_by(IngestionJob.created_at).limit(1).with_for_update(skip_locked=True))


def process_pending(db: Session, max_jobs: int = 50) -> int:
    n = 0
    while n < max_jobs and (job := claim_next(db)):
        process_job(db, job)
        n += 1
    return n
