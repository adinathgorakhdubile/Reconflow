"""SQLite engine configuration and idempotent schema initialization."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import Engine, create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker

from reconflow.database.models import Base, SchemaMigration

CURRENT_SCHEMA_VERSION = "0001_initial"


def create_sqlite_engine(db_path: Path | str) -> Engine:
    """Create a SQLAlchemy Engine for SQLite with foreign key enforcement enabled."""
    if str(db_path) != ":memory:":
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        url = f"sqlite:///{path.resolve()}"
        is_memory = False
    else:
        url = "sqlite:///:memory:"
        is_memory = True

    engine = create_engine(url, connect_args={"timeout": 30}, future=True)

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_conn: object, _conn_record: object) -> None:
        cursor = dbapi_conn.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=30000")
        if not is_memory:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()

    return engine


def init_database(engine: Engine) -> sessionmaker[Session]:
    """Create tables idempotently and record the schema migration version."""
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    with factory() as session:
        existing = session.scalar(
            select(SchemaMigration).where(SchemaMigration.version == CURRENT_SCHEMA_VERSION)
        )
        if existing is None:
            session.add(SchemaMigration(version=CURRENT_SCHEMA_VERSION))
            session.commit()
    return factory

