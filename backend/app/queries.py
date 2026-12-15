"""Read models used by the UI, report snapshots and exports."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import defer

from .database import Alert, Event, Incident, Report, iso

PAGE_SIZE = 2000


async def alerts(
    session,
    incident_id: int | None = None,
    *,
    before: tuple[datetime, int] | None = None,
):
    query = select(Alert, Event.payload).join(Event, Event.id == Alert.id)
    if incident_id is None:
        if before is not None:
            # Imports can be out of order or share the same event time.
            query = query.where(tuple_(Event.observed_at, Alert.id) < before)
        query = query.order_by(Event.observed_at.desc(), Alert.id.desc()).limit(
            PAGE_SIZE
        )
    else:
        query = query.where(Alert.incident_id == incident_id).order_by(
            Event.observed_at, Alert.id
        )
    return [
        {
            "id": a.id,
            "incident_id": a.incident_id,
            "event": payload,
            "analysis": a.analysis,
            "risk": a.risk,
            "technique": a.technique,
            "technique_name": a.technique_name,
            "tactic": a.tactic,
        }
        for a, payload in await session.execute(query)
    ]


def incident_info(item: Incident) -> dict:
    return {
        "id": item.id,
        "title": item.title,
        "status": item.status,
        "risk": item.risk,
        "first_seen": iso(item.first_seen),
        "last_seen": iso(item.last_seen),
        "alert_count": item.alert_count,
        "host": item.host,
        "recommendations": item.recommendations,
    }


def report_info(item: Report) -> dict:
    return {
        "id": item.id,
        "incident_id": item.incident_id,
        "title": item.title,
        "created_at": iso(item.created_at),
    }


async def period_counts(session):
    """Count occurrences and unique alerts across all pages in one query."""
    now = datetime.now(UTC)
    metrics = {
        "logs": func.sum(Event.occurrences),
        "fp": func.sum(Event.occurrences).filter(Alert.verdict == "FP"),
        "alerts": func.count(Alert.id),
    }
    periods = (0, 1, 6, 24, 168)
    columns = []
    for hours in periods:
        # Match the dashboard's allowance for slight clock skew.
        window = Event.observed_at.between(
            now - timedelta(hours=hours), now + timedelta(minutes=1)
        )
        for name, metric in metrics.items():
            value = metric.filter(window) if hours else metric
            columns.append(value.label(f"{name}_{hours}"))
    query = select(*columns).select_from(Event).join(Alert, Alert.id == Event.id)
    counts = (await session.execute(query)).mappings().one()
    return {
        str(hours): {name: counts[f"{name}_{hours}"] or 0 for name in metrics}
        for hours in periods
    }


async def overview(session):
    periods = await period_counts(session)
    incidents = select(Incident).order_by(
        Incident.risk.desc(), Incident.last_seen.desc()
    )
    reports = (
        select(Report).options(defer(Report.detail)).order_by(Report.created_at.desc())
    )
    return {
        "alerts": await alerts(session),
        "incidents": [incident_info(i) for i in await session.scalars(incidents)],
        "reports": [report_info(r) for r in await session.scalars(reports)],
        "total_logs": periods["0"]["logs"],
        "total_fp": periods["0"]["fp"],
        "total_alerts": periods["0"]["alerts"],
        "periods": periods,
    }
