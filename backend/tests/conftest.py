# Shared test fixtures: in-memory or PostgreSQL database, seeded users and sources, and ingestion helpers.
import os
os.environ.setdefault("ALIXER_DATABASE_URL", "sqlite://")
os.environ.setdefault("ALIXER_SECRET_KEY", "test-secret-key-test-secret-key-0123456789")
os.environ.setdefault("ALIXER_ADMIN_PASSWORD", "AdminPassw0rd!234")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from app.core.database import Base, get_db
from app.core.security import hash_password
from app.main import create_app
from app.models import Role, User
from app.services.bootstrap import seed
import app.models  # noqa


@pytest.fixture
def db_factory():
    pg = os.environ.get("TEST_PG_URL")  # run the whole suite against real PostgreSQL: TEST_PG_URL=postgresql+psycopg://...
    if pg:
        engine = create_engine(pg)
        Base.metadata.drop_all(engine)
    else:
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    from app.api import deps
    from app.api.v1 import auth as auth_mod
    auth_mod._login_hits.clear()
    deps._hits.clear()
    with factory() as s:
        seed(s)
        viewer = s.query(Role).filter_by(name="viewer").one()
        s.add(User(username="vera", email="vera@example.com",
                   password_hash=hash_password("ViewerPassw0rd!1"), role_id=viewer.id))
        s.commit()
    yield factory
    if pg:
        engine.dispose()


@pytest.fixture
def client(db_factory):
    app = create_app()
    def override():
        with db_factory() as s:
            yield s
    app.dependency_overrides[get_db] = override
    return TestClient(app)


def login(client, username, password):
    return client.post("/api/v1/auth/login", json={"username": username, "password": password})


@pytest.fixture
def db(db_factory):
    with db_factory() as s:
        yield s


def make_source(db, name="src", stype="linux", method="upload", parser="linux_auth", address=None, simulated=True):
    from app.models import LogSource
    s = LogSource(name=name, source_type=stype, method=method, parser=parser, address=address, simulated=simulated,
                  hostname="server01" if stype == "linux" else None)
    db.add(s)
    db.commit()
    return s


def run_ingest(db, source, text, filename="x.log", parser=None, method="file"):
    from app.services.ingestion.jobs import create_job, process_pending
    job = create_job(db, source, method, text, parser, filename)
    process_pending(db)
    db.refresh(job)
    return job
