"""Normalize, deduplicate, classify and commit an entire batch atomically."""

import hashlib
import json
from datetime import datetime

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from .behavior import enrich_batch
from .correlation import UNMAPPED, Correlator, risk_score, technique_for
from .database import Alert, Event
from .ingest import MAX_EVENTS, normalize
from .live import normalize_live, view
from .schemas import AnalysisBatch


class EngineUnavailable(RuntimeError):
    pass


def build_events(normalized: list[dict]) -> dict[str, Event]:
    events = {}
    for data in normalized:
        ts = datetime.fromisoformat(data["timestamp"])
        if not 1970 <= ts.year <= 9998:
            raise ValueError("Ano fora do intervalo de análise.")
        # A receive timestamp cannot identify repeat uploads of a timeless row.
        canonical = data.copy()
        if data.pop("_timestamp_inferred", False):
            canonical.pop("timestamp")
        digest = hashlib.sha256(
            json.dumps(canonical, sort_keys=True).encode()
        ).hexdigest()
        events.setdefault(
            digest,
            Event(
                fingerprint=digest,
                observed_at=ts,
                host=data["host"],
                username=data["user"],
                src_ip=data["src_ip"],
                dst_ip=data["dst_ip"],
                occurrences=data["count"],
                payload=data,
            ),
        )
    return events


def normalize_rows(rows: list[dict], source: str) -> list[dict]:
    if len(rows) > MAX_EVENTS:
        raise ValueError(f"Máximo de {MAX_EVENTS} registros por lote.")
    normalized = []
    for index, row in enumerate(rows, start=1):
        try:
            normalized.append(normalize(row, source))
        except ValueError as error:
            raise ValueError(f"Evento {index}. {error}") from None
    return normalized


def prepare_live(rows: list[dict], host: str, criticality: int):
    if len(rows) > MAX_EVENTS:
        raise ValueError(f"Máximo de {MAX_EVENTS} registros por lote.")
    candidates, views = [], []
    for index, row in enumerate(rows, start=1):
        try:
            data, priority = normalize_live(row, host, criticality)
        except ValueError as error:
            raise ValueError(f"Evento {index}. {error}") from None
        views.append(view(data, priority))
        if priority == "candidate":
            candidates.append(data)
    return candidates, views


async def analyze(client: httpx.AsyncClient, events: list[Event]):
    try:
        response = await client.post(
            "/analyze", json={"events": [e.payload for e in events]}
        )
        response.raise_for_status()
        analyses = AnalysisBatch.model_validate_json(response.content).results
        if len(events) != len(analyses):
            raise ValueError("Resposta incompleta.")
        return analyses
    except (httpx.HTTPError, ValueError) as exc:
        raise EngineUnavailable(
            "Motor de IA indisponível ou resposta inválida. Lote não salvo."
        ) from exc


async def persist(
    session: AsyncSession,
    client: httpx.AsyncClient,
    normalized: list[dict],
    received: int,
) -> dict:
    """Caller owns the transaction and serializes writers for consistent baselines."""
    unique = await run_in_threadpool(build_events, normalized)
    existing = await session.scalars(
        select(Event.fingerprint).where(Event.fingerprint.in_(unique.keys()))
    )
    for key in existing:
        unique.pop(key)
    events = sorted(unique.values(), key=lambda item: item.observed_at)
    result = {
        "received": received,
        "inserted": len(events),
        "duplicates": len(normalized) - len(events),
        "incidents": 0,
    }
    if not events:
        return result

    await enrich_batch(session, events)
    analyses = await analyze(client, events)
    chains = Correlator()
    await chains.load(session, events[0].observed_at, events[-1].observed_at)
    pending = []
    for event, analysis in zip(events, analyses, strict=True):
        positive = analysis.verdict == "TP"
        technique = technique_for(analysis.category, event.payload) if positive else UNMAPPED
        risk = risk_score(analysis, event.payload["criticality"], technique)
        incident = chains.attach(event, technique, risk) if positive else None
        alert = Alert(
            risk=risk,
            verdict=analysis.verdict,
            analysis=analysis.model_dump(),
            technique=technique.code,
            technique_name=technique.name,
            tactic=technique.tactic,
        )
        pending.append((event, alert, incident))

    session.add_all(events)
    session.add_all(sorted(chains.changed, key=lambda incident: incident.first_seen))
    await session.flush()
    for event, alert, incident in pending:
        alert.id = event.id
        alert.incident_id = incident.id if incident is not None else None
        session.add(alert)
    result["incidents"] = len(chains.changed)
    return result


async def ingest_batch(
    session: AsyncSession,
    client: httpx.AsyncClient,
    rows: list[dict],
    source: str = "auto",
) -> dict:
    normalized = await run_in_threadpool(normalize_rows, rows, source)
    return await persist(session, client, normalized, len(rows))


async def ingest_live(
    session: AsyncSession,
    client: httpx.AsyncClient,
    rows: list[dict],
    host: str,
    criticality: int,
) -> tuple[dict, list[dict]]:
    """Persist candidates only. Returns the result and the live projection of all rows."""
    candidates, views = await run_in_threadpool(prepare_live, rows, host, criticality)
    result = {"received": len(rows), "inserted": 0, "duplicates": 0, "incidents": 0}
    if candidates:
        result.update(await persist(session, client, candidates, len(candidates)))
        result["received"] = len(rows)
    result["routine"] = len(rows) - len(candidates)
    return result, views
