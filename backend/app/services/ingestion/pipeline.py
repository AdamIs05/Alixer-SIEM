# this is made by Adam Iskandar @adamiiskandr
# Core ingestion pipeline: splits input into records, parses and normalizes them, removes duplicates, stores events and quarantines bad records.
import csv
import hashlib
import json
import uuid
from collections.abc import Iterable, Iterator
from datetime import datetime
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models import Event, IngestionError, IngestionJob, LogSource
from app.services.parsing import Ctx, ParseError, Record, get_parser
from app.utils.time import aware

MAX_LINE = 8192
MAX_STORED_ERRORS = 1000
CHUNK = 500


def iter_records(filename: str | None, text: str) -> Iterator[tuple[int, Record]]:
    ext = (filename or "").rsplit(".", 1)[-1].lower()
    if ext == "json":
        try:
            obj = json.loads(text)
        except ValueError:
            yield 1, Record(raw=text[:MAX_LINE], error="invalid JSON document")
            return
        items = obj.get("events", [obj]) if isinstance(obj, dict) else obj
        for i, it in enumerate(items if isinstance(items, list) else [items], 1):
            yield i, Record(raw=json.dumps(it, sort_keys=True), data=it if isinstance(it, dict) else None,
                            error=None if isinstance(it, dict) else "record is not a JSON object")
        return
    lines = text.splitlines()
    header = None
    if ext == "csv" and lines:
        header = next(csv.reader([lines[0]]))
        lines = lines[1:]
    for n, line in enumerate(lines, 2 if header else 1):
        if not line.strip():
            continue
        if len(line) > MAX_LINE:
            yield n, Record(raw=line[:MAX_LINE], error=f"line exceeds {MAX_LINE} characters")
        elif header:
            row = next(csv.reader([line]))
            if len(row) != len(header):
                yield n, Record(raw=line, error="CSV column count mismatch")
            else:
                yield n, Record(raw=line, data=dict(zip(header, row)))
        else:
            yield n, Record(raw=line)


def api_records(events: list[dict]) -> Iterator[tuple[int, Record]]:
    for i, e in enumerate(events, 1):
        yield i, Record(raw=json.dumps(e, sort_keys=True), data=e)


def dedup_hash(source_id, raw: str) -> str:
    return hashlib.sha256(f"{source_id}|{raw}".encode()).hexdigest()


def ingest(db: Session, job: IngestionJob, source: LogSource, parser_name: str,
           records: Iterable[tuple[int, Record]], received_at: datetime) -> tuple[datetime | None, datetime | None]:
    parser = get_parser(parser_name)
    ctx = Ctx(received_at=received_at, source_type=source.source_type, default_hostname=source.hostname)
    seen: set[str] = set()
    lo = hi = None
    stored_errors = 0

    def flush(chunk: list[tuple[int, Record, str]]):
        nonlocal lo, hi
        existing = set(db.scalars(select(Event.dedup_hash).where(
            Event.source_id == source.id, Event.dedup_hash.in_([h for _, _, h in chunk]))))
        for n, rec, h in chunk:
            job.total_count += 1
            if h in existing or h in seen:
                job.duplicate_count += 1
                continue
            try:
                f = parser.fn(rec, ctx)
            except ParseError as e:
                quarantine(n, rec.raw, str(e))
                continue
            except Exception as e:  # a parser bug must not kill the worker
                quarantine(n, rec.raw, f"parser failure: {type(e).__name__}")
                continue
            seen.add(h)
            ts = f["timestamp"]
            lo, hi = (ts if lo is None or ts < lo else lo), (ts if hi is None or ts > hi else hi)
            db.add(Event(
                id=uuid.uuid4(), timestamp=ts, received_at=received_at, source_id=source.id, source_type=source.source_type,
                hostname=f.get("hostname") or source.hostname, source_ip=f.get("source_ip"), destination_ip=f.get("destination_ip"),
                username=f.get("username"), category=f["category"], event_type=f["event_type"], severity=f["severity"],
                application=f.get("application"), process_name=f.get("process_name"), message=f["message"][:4000],
                raw_log=rec.raw, meta=f.get("metadata", {}), parser_name=parser.name, parser_version=parser.version,
                parse_status="success", dedup_hash=h))
            job.accepted_count += 1
        db.flush()

    def quarantine(n: int, raw: str, err: str):
        nonlocal stored_errors
        job.error_count += 1
        if stored_errors < MAX_STORED_ERRORS:
            stored_errors += 1
            db.add(IngestionError(job_id=job.id, line_no=n, error=err[:500], raw=raw[:2000]))

    chunk: list[tuple[int, Record, str]] = []
    for n, rec in records:
        if rec.error:
            job.total_count += 1
            quarantine(n, rec.raw, rec.error)
            continue
        chunk.append((n, rec, dedup_hash(source.id, rec.raw)))
        if len(chunk) >= CHUNK:
            flush(chunk)
            chunk = []
    if chunk:
        flush(chunk)

    source.total_count += job.total_count
    source.accepted_count += job.accepted_count
    source.rejected_count += job.error_count
    if hi is not None:
        if source.last_event_at is None or hi > aware(source.last_event_at):
            source.last_event_at = hi
        source.status = "active"
    if job.error_count and not job.accepted_count and job.total_count:
        source.status = "error"
    return lo, hi
