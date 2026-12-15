"""SQLAlchemy storage and Alembic bootstrap shared by CLI and API."""

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar

from alembic import command
from alembic.config import Config
from sqlalchemy import JSON, DateTime, ForeignKey, String
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

ROOT = Path(__file__).resolve().parents[1]


def database_url() -> str:
    return os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./mahoraga.db")


def aware(value: datetime) -> datetime:
    # SQLite strips the offset from our UTC columns.
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def iso(value: datetime) -> str:
    return aware(value).astimezone(UTC).isoformat().replace("+00:00", "Z")


class Base(DeclarativeBase):
    type_annotation_map: ClassVar = {
        dict: JSON(),
        list[str]: JSON(),
        datetime: DateTime(timezone=True),
    }


class Event(Base):
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    observed_at: Mapped[datetime] = mapped_column(index=True)
    host: Mapped[str] = mapped_column(String(128), index=True)
    username: Mapped[str] = mapped_column(String(128), index=True)
    src_ip: Mapped[str] = mapped_column(String(45), index=True)
    dst_ip: Mapped[str] = mapped_column(String(45))
    occurrences: Mapped[int]
    payload: Mapped[dict]


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str]
    host: Mapped[str]
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime] = mapped_column(index=True)
    status: Mapped[str] = mapped_column(String(16), default="open")
    risk: Mapped[int]
    alert_count: Mapped[int]
    recommendations: Mapped[list[str]]


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(ForeignKey("events.id"), primary_key=True)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id"), index=True
    )
    risk: Mapped[int]
    verdict: Mapped[str] = mapped_column(String(2))
    analysis: Mapped[dict]
    technique: Mapped[str] = mapped_column(String(12), index=True)
    technique_name: Mapped[str]
    tactic: Mapped[str]


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    created_at: Mapped[datetime]
    title: Mapped[str]
    detail: Mapped[dict]


class Agent(Base):
    """Host monitorado pelo agente nativo. O snapshot guarda o último inventário."""

    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(128))
    os: Mapped[str] = mapped_column(String(160), default="")
    ip: Mapped[str] = mapped_column(String(45), default="")
    version: Mapped[str] = mapped_column(String(32), default="")
    criticality: Mapped[int] = mapped_column(default=3)
    response_enabled: Mapped[bool] = mapped_column(default=False)
    cpu_percent: Mapped[float] = mapped_column(default=0.0)
    memory_percent: Mapped[float] = mapped_column(default=0.0)
    process_count: Mapped[int] = mapped_column(default=0)
    socket_count: Mapped[int] = mapped_column(default=0)
    collectors: Mapped[dict] = mapped_column(default=dict)
    snapshot: Mapped[dict] = mapped_column(default=dict)
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime] = mapped_column(index=True)


class AgentCommand(Base):
    """Comando de resposta pendente ou concluído. Também serve de trilha de auditoria."""

    __tablename__ = "agent_commands"

    id: Mapped[int] = mapped_column(primary_key=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), index=True)
    action: Mapped[str] = mapped_column(String(32))
    payload: Mapped[dict]
    status: Mapped[str] = mapped_column(String(16), default="pending")
    result: Mapped[str] = mapped_column(String(512), default="")
    requested_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]


def _upgrade(connection: Connection):
    config = Config(str(ROOT / "alembic.ini"))
    config.attributes["connection"] = connection
    command.upgrade(config, "head")


async def migrate(engine: AsyncEngine):
    async with engine.begin() as connection:
        await connection.run_sync(_upgrade)
