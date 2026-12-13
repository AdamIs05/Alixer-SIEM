"""Load the SIMULATED sample datasets through the real pipeline (idempotent: duplicates are skipped).
Usage: python -m app.services.demo   (set ALIXER_SAMPLE_DIR; default ../sample-data)"""
import os
from pathlib import Path
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.database import get_engine
from app.models import LogSource
from app.services.bootstrap import seed
from app.services.ingestion.jobs import create_job, process_pending

DATASETS = [("DEMO linux-auth-01 (simulated)", "linux", "linux_auth", "linux/auth_simulated.log", "server01"),
            ("DEMO windows-ws01 (simulated)", "windows", "windows_json", "windows/security_simulated.jsonl", "WS01"),
            ("DEMO firewall-fw01 (simulated)", "firewall", "firewall_kv", "firewall/firewall_simulated.log", "fw01"),
            ("DEMO network-sw01 (simulated)", "network", "firewall_kv", "network/network_simulated.log", "sw01")]


def load(db: Session, sample_dir: Path) -> dict:
    seed(db)
    out = {}
    for name, stype, parser, rel, host in DATASETS:
        src = db.scalar(select(LogSource).where(LogSource.name == name))
        if not src:
            src = LogSource(name=name, source_type=stype, method="upload", parser=parser, hostname=host, simulated=True)
            db.add(src)
            db.commit()
        text = (sample_dir / rel).read_text()
        job = create_job(db, src, "file", text, filename=os.path.basename(rel))
        process_pending(db)
        db.refresh(job)
        out[rel] = (job.status, job.accepted_count, job.duplicate_count, job.error_count)
    return out


if __name__ == "__main__":
    d = Path(os.getenv("ALIXER_SAMPLE_DIR", Path(__file__).resolve().parents[3] / "sample-data"))
    with Session(get_engine()) as s:
        for k, v in load(s, d).items():
            print(k, v)
