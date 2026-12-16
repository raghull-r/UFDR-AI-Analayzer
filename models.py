"""Database models and schema management for UFDR AI Analyzer."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import text
from sqlmodel import Field, SQLModel, create_engine

_engine = None
_engine_url: Optional[str] = None


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_database_url() -> str:
    """Return configured SQLite database URL."""
    db_path = os.getenv("UFDR_DB_PATH", "ufdr.db")
    if db_path.startswith("sqlite:///"):
        return db_path
    return f"sqlite:///{db_path}"


def get_engine(db_url: Optional[str] = None):
    """Return singleton SQLAlchemy/SQLModel engine for the UFDR SQLite database."""
    global _engine, _engine_url
    target_url = db_url or get_database_url()
    if _engine is None or _engine_url != target_url:
        _engine = create_engine(
            target_url,
            echo=False,
            connect_args={"check_same_thread": False},
        )
        _engine_url = target_url
    return _engine


def reset_engine() -> None:
    """Reset the cached database engine (useful for tests or DB reloads)."""
    global _engine, _engine_url
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _engine_url = None


class Case(SQLModel, table=True, extend_existing=True):
    """Represents an imported UFDR forensic extraction case."""

    id: Optional[int] = Field(default=None, primary_key=True)
    case_name: str = Field(default="Default Investigation Case")
    device_name: Optional[str] = Field(default=None)
    owner: Optional[str] = Field(default=None)
    extraction_date: Optional[str] = Field(default=None)
    source_folder: Optional[str] = Field(default=None)
    notes: Optional[str] = Field(default=None)
    status: str = Field(default="active")
    created_at: str = Field(default_factory=_utc_now_iso)
    total_contacts: int = Field(default=0)
    total_messages: int = Field(default=0)
    total_calls: int = Field(default=0)
    total_media: int = Field(default=0)


class Contact(SQLModel, table=True, extend_existing=True):
    """Extracted device contact record."""

    id: Optional[int] = Field(default=None, primary_key=True)
    name: Optional[str] = Field(default=None)
    phone: Optional[str] = Field(default=None)
    email: Optional[str] = Field(default=None)
    notes: Optional[str] = Field(default=None)
    case_id: Optional[int] = Field(default=None, foreign_key="case.id")


class Message(SQLModel, table=True, extend_existing=True):
    """Extracted SMS / messaging application communication record."""

    id: Optional[int] = Field(default=None, primary_key=True)
    timestamp: Optional[str] = Field(default=None)
    sender: Optional[str] = Field(default=None)
    receiver: Optional[str] = Field(default=None)
    body: Optional[str] = Field(default=None)
    source: Optional[str] = Field(default=None)
    attachments: Optional[str] = Field(default=None)
    # AI & forensic enrichment fields
    sentiment_score: Optional[float] = Field(default=None)
    risk_level: Optional[str] = Field(default="unknown")
    topics: Optional[str] = Field(default=None)
    ai_summary: Optional[str] = Field(default=None)
    flagged_keywords: Optional[str] = Field(default=None)
    risk_reasons: Optional[str] = Field(default=None)
    case_id: Optional[int] = Field(default=None, foreign_key="case.id")


class Call(SQLModel, table=True, extend_existing=True):
    """Extracted voice call log record."""

    id: Optional[int] = Field(default=None, primary_key=True)
    timestamp: Optional[str] = Field(default=None)
    caller: Optional[str] = Field(default=None)
    callee: Optional[str] = Field(default=None)
    duration: Optional[int] = Field(default=0)
    type: Optional[str] = Field(default=None)
    # AI & forensic enrichment fields
    risk_level: Optional[str] = Field(default="unknown")
    call_pattern: Optional[str] = Field(default=None)
    risk_reasons: Optional[str] = Field(default=None)
    case_id: Optional[int] = Field(default=None, foreign_key="case.id")


class MediaFile(SQLModel, table=True, extend_existing=True):
    """Extracted multimedia artifact and associated metadata/analysis."""

    id: Optional[int] = Field(default=None, primary_key=True)
    filename: Optional[str] = Field(default=None)
    file_path: Optional[str] = Field(default=None)
    file_type: Optional[str] = Field(default=None)
    message_id: Optional[int] = Field(default=None, foreign_key="message.id")

    # AI analysis fields
    ai_description: Optional[str] = Field(default=None)
    detected_objects: Optional[str] = Field(default=None)
    contains_text: Optional[str] = Field(default=None)
    faces_detected: Optional[int] = Field(default=0)
    risk_level: Optional[str] = Field(default="unknown")
    tags: Optional[str] = Field(default=None)

    # Forensic file metadata fields
    file_size: Optional[int] = Field(default=None)
    sha256_hash: Optional[str] = Field(default=None)
    mime_type: Optional[str] = Field(default=None)
    width: Optional[int] = Field(default=None)
    height: Optional[int] = Field(default=None)
    exif_json: Optional[str] = Field(default=None)
    modified_time: Optional[str] = Field(default=None)
    case_id: Optional[int] = Field(default=None, foreign_key="case.id")


class LocationLog(SQLModel, table=True, extend_existing=True):
    """Device GPS / location ping extracted from UFDR system logs."""

    id: Optional[int] = Field(default=None, primary_key=True)
    timestamp: Optional[str] = Field(default=None)
    latitude: Optional[float] = Field(default=None)
    longitude: Optional[float] = Field(default=None)
    source: Optional[str] = Field(default="system/location_log.json")
    case_id: Optional[int] = Field(default=None, foreign_key="case.id")


class WifiLog(SQLModel, table=True, extend_existing=True):
    """Device Wi-Fi association log extracted from UFDR system logs."""

    id: Optional[int] = Field(default=None, primary_key=True)
    timestamp: Optional[str] = Field(default=None)
    ssid: Optional[str] = Field(default=None)
    bssid: Optional[str] = Field(default=None)
    case_id: Optional[int] = Field(default=None, foreign_key="case.id")


class Incident(SQLModel, table=True, extend_existing=True):
    """Pre-flagged forensic incident record from UFDR extraction."""

    id: Optional[int] = Field(default=None, primary_key=True)
    external_id: Optional[int] = Field(default=None)
    timestamp: Optional[str] = Field(default=None)
    incident_type: Optional[str] = Field(default=None)
    detail: Optional[str] = Field(default=None)
    related_phones: Optional[str] = Field(default=None)
    location: Optional[str] = Field(default=None)
    media_ref: Optional[str] = Field(default=None)
    risk_level: Optional[str] = Field(default="high")
    case_id: Optional[int] = Field(default=None, foreign_key="case.id")


class EvidenceArtifact(SQLModel, table=True, extend_existing=True):
    """Cryptographic hash & integrity record for each original evidence file."""

    id: Optional[int] = Field(default=None, primary_key=True)
    case_id: Optional[int] = Field(default=None, foreign_key="case.id")
    file_path: str
    relative_path: str
    artifact_type: str = Field(default="data")
    file_size: int = Field(default=0)
    sha256_hash: str
    imported_at: str = Field(default_factory=_utc_now_iso)
    last_verified_at: Optional[str] = Field(default=None)
    integrity_status: str = Field(default="verified")


class AuditLog(SQLModel, table=True, extend_existing=True):
    """Chain-of-custody and investigation action audit log."""

    id: Optional[int] = Field(default=None, primary_key=True)
    timestamp: str = Field(default_factory=_utc_now_iso)
    action: str
    category: str = Field(default="system")
    actor: str = Field(default="Investigator")
    target: Optional[str] = Field(default=None)
    details: Optional[str] = Field(default=None)
    status: str = Field(default="success")
    case_id: Optional[int] = Field(default=None, foreign_key="case.id")


class ReportRecord(SQLModel, table=True, extend_existing=True):
    """Tracks generated PDF/CSV forensic investigation reports."""

    id: Optional[int] = Field(default=None, primary_key=True)
    case_id: Optional[int] = Field(default=None, foreign_key="case.id")
    title: str
    report_type: str = Field(default="pdf")
    generated_at: str = Field(default_factory=_utc_now_iso)
    file_path: Optional[str] = Field(default=None)
    csv_path: Optional[str] = Field(default=None)
    record_count: int = Field(default=0)
    summary_excerpt: Optional[str] = Field(default=None)


# Backward-compatible schema migrations for older ufdr.db files
_COLUMN_MIGRATIONS = {
    "contact": [
        ("case_id", "INTEGER"),
    ],
    "message": [
        ("flagged_keywords", "TEXT"),
        ("risk_reasons", "TEXT"),
        ("case_id", "INTEGER"),
    ],
    "call": [
        ("risk_reasons", "TEXT"),
        ("case_id", "INTEGER"),
    ],
    "mediafile": [
        ("file_size", "INTEGER"),
        ("sha256_hash", "TEXT"),
        ("mime_type", "TEXT"),
        ("width", "INTEGER"),
        ("height", "INTEGER"),
        ("exif_json", "TEXT"),
        ("modified_time", "TEXT"),
        ("case_id", "INTEGER"),
    ],
}


def ensure_schema(engine=None) -> None:
    """Create missing tables and safely add new columns to legacy SQLite tables."""
    target_engine = engine or get_engine()
    SQLModel.metadata.create_all(target_engine)

    with target_engine.begin() as conn:
        for table_name, columns in _COLUMN_MIGRATIONS.items():
            existing_rows = conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
            existing_cols = {row[1] for row in existing_rows}
            for col_name, col_type in columns:
                if col_name not in existing_cols:
                    conn.execute(
                        text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}")
                    )
