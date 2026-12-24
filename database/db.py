
"""Database connection and initialization for GhostTrace SQLite."""

from contextlib import contextmanager
from threading import Lock
from typing import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session

from config.settings import settings
from database.models import Base
from src.utils.logger import get_logger

logger = get_logger(__name__)

_engine = None
_SessionLocal = None
_init_lock = Lock()


def get_engine(db_path: str | None = None):
    """Get or create the SQLAlchemy engine."""
    global _engine, _SessionLocal
    target_path = db_path or settings.ghosttrace_db_path

    if _engine is None or db_path is not None:
        engine = create_engine(
            f"sqlite:///{target_path}",
            connect_args={"check_same_thread": False},
            echo=False,
        )
        if db_path is None:
            _engine = engine
            _SessionLocal = sessionmaker(
                autocommit=False,
                autoflush=False,
                bind=_engine
            )
        return engine

    return _engine


def init_db(db_path: str | None = None) -> None:
    """Initialize database tables safely."""
    engine = get_engine(db_path)

    with _init_lock:
        with engine.connect() as connection:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                Base.metadata.create_all(bind=connection)
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    logger.info(
        "SQLite database initialized at %s",
        db_path or settings.ghosttrace_db_path
    )


@contextmanager
def get_session(db_path: str | None = None) -> Generator[Session, None, None]:
    """Provide a transactional scope around a series of operations."""
    if db_path is not None:
        engine = get_engine(db_path)
        SessionMaker = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=engine
        )
        session = SessionMaker()
    else:
        if _SessionLocal is None:
            init_db()
        session = _SessionLocal()

    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
