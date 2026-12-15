"""Mahoraga AI SOC HTTP API."""

import asyncio
import os
import time
from contextlib import asynccontextmanager, suppress
from typing import Annotated, Any, Literal

import httpx
from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Path,
    Query,
    Request,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response, StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from starlette.concurrency import run_in_threadpool

from . import agents, queries, reports, splunk
from .auth import (
    Accounts,
    Credentials,
    Principal,
    admin,
    agent_access,
    agent_key,
    current_user,
)
from .database import Agent, Event, Incident, Report, database_url, migrate
from .ingest import MAX_BYTES, parse_file
from .pipeline import EngineUnavailable, ingest_batch, ingest_live
from .schemas import (
    CommandRequest,
    CommandResult,
    ForwardAlert,
    Heartbeat,
    LiveBatch,
    Source,
    SplunkQuery,
    StatusChange,
)

# Agent batches carry inventories of up to 500 processes and 400 sockets.
AGENT_LIMIT = 2 * 1024 * 1024
AgentPath = Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]{8,64}$")]


@asynccontextmanager
async def lifespan(app: FastAPI):
    state = app.state
    state.accounts = await run_in_threadpool(Accounts)
    state.agent_token = agent_key()
    state.subscribers = set()
    state.channels = set()
    # One writer per process. The provided deployment runs one Uvicorn worker.
    state.writer = asyncio.Lock()
    database = create_async_engine(
        database_url(), pool_pre_ping=True, hide_parameters=True
    )
    state.sessions = async_sessionmaker(database, expire_on_commit=False)
    url = os.getenv("AI_ENGINE_URL", "http://127.0.0.1:8001")
    try:
        await migrate(database)
        async with httpx.AsyncClient(
            base_url=url, timeout=60, trust_env=False
        ) as client:
            state.client = client
            yield
    finally:
        await database.dispose()


app = FastAPI(title="Mahoraga AI SOC", version="1.1", lifespan=lifespan)
api = APIRouter(prefix="/api")


@app.middleware("http")
async def request_limits(request: Request, call_next):
    if request.method in ("POST", "PATCH", "PUT"):
        # Multipart headers get a small allowance. Limit the actual file below.
        if request.url.path.endswith("/ingest/upload"):
            limit = MAX_BYTES + 65536
        elif request.url.path.startswith("/api/v1/"):
            limit = AGENT_LIMIT
        else:
            limit = 16384
        declared = request.headers.get(
            "content-length", "" if "transfer-encoding" in request.headers else "0"
        )
        if not declared.isdecimal() or len(declared) > 10 or int(declared) > limit:
            return JSONResponse(
                {"detail": "Envie o tamanho correto do corpo dentro do limite."}, 413
            )
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def validation_error(_request, _error):
    return JSONResponse(
        {"detail": "Dados inválidos. Confira os campos e o formato da requisição."}, 422
    )


@app.exception_handler(splunk.SplunkError)
async def splunk_error(_request, error):
    return JSONResponse({"detail": str(error)}, 502)


@app.exception_handler(EngineUnavailable)
async def engine_error(_request, error):
    return JSONResponse({"detail": str(error)}, 503)


async def session(request: Request):
    async with request.app.state.sessions() as db:
        yield db


User = Annotated[Principal, Depends(current_user)]
Database = Annotated[AsyncSession, Depends(session)]
ID = Annotated[int, Path(gt=0, le=2147483647)]


def notify(request: Request):
    # Coalesce changes while a client is busy refreshing its view.
    for subscriber in request.app.state.subscribers:
        subscriber.set()


def publish(state: Any, item: dict) -> None:
    """Fan out live messages to WebSocket clients. Slow clients drop messages."""
    for queue in list(state.channels):
        with suppress(asyncio.QueueFull):
            queue.put_nowait(item)


@api.get("/health")
async def health(db: Database):
    await db.execute(select(1))
    return {"status": "ok"}


@api.post("/auth/login")
async def login(request: Request, data: Credentials):
    client = request.client.host if request.client else ""
    return await request.app.state.accounts.login(client, data)


@api.get("/overview")
async def overview(request: Request, user: User, db: Database):
    state = request.app.state
    connector = splunk.status()
    try:
        online = (await state.client.get("/health", timeout=2)).is_success
    except httpx.HTTPError:
        online = False
    return {
        **await queries.overview(db),
        **user.public(),
        "splunk_configured": connector["configured"],
        "engine_online": online,
        "agents": await agents.overview(db),
        "agent_ingest": bool(state.agent_token),
    }


@api.get("/alerts")
async def alert_history(
    user: User,
    db: Database,
    before_id: Annotated[int | None, Query(gt=0, le=2147483647)] = None,
):
    cursor = None
    if before_id is not None:
        observed = await db.scalar(
            select(Event.observed_at).where(Event.id == before_id)
        )
        if observed is None:
            raise HTTPException(404, "Alerta de referência não encontrado.")
        cursor = observed, before_id
    return {"alerts": await queries.alerts(db, before=cursor)}


@api.get("/stream")
async def stream(request: Request, user: User):
    async def listen():
        changed = asyncio.Event()
        subscribers = request.app.state.subscribers
        subscribers.add(changed)
        try:
            yield "event: ready\ndata: {}\n\n"
            while (remaining := user.exp - time.time()) > 0:
                try:
                    await asyncio.wait_for(changed.wait(), min(remaining, 15))
                    changed.clear()
                    yield "event: update\ndata: {}\n\n"
                except TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            subscribers.discard(changed)

    return StreamingResponse(
        listen(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"}
    )


async def persist(request: Request, rows: list[dict], source: Source = "auto"):
    state = request.app.state
    try:
        async with state.writer, state.sessions.begin() as db:
            result = await ingest_batch(db, state.client, rows, source)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    if result["inserted"]:
        notify(request)
    return result


@api.post("/ingest/upload")
async def upload(
    request: Request,
    user: User,
    file: Annotated[UploadFile, File()],
    source: Annotated[Source, Form()] = "auto",
):
    content = await file.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise HTTPException(413, "O arquivo excede 5 MiB.")
    try:
        rows = await run_in_threadpool(parse_file, file.filename or "", content, source)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    return await persist(request, rows, source)


@api.post("/splunk/pull", dependencies=[Depends(admin)])
async def pull(request: Request, data: SplunkQuery):
    try:
        rows = await splunk.pull(data.query)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    return await persist(request, rows)


@api.post("/splunk/hec", dependencies=[Depends(admin)])
async def forward(db: Database, data: ForwardAlert):
    event = await db.get(Event, data.alert_id)
    if event is None:
        raise HTTPException(404, "Alerta não encontrado.")
    return {"sent": await splunk.send_hec([event.payload])}


@api.post("/v1/ingest/live", dependencies=[Depends(agent_access)])
async def ingest_telemetry(request: Request, data: LiveBatch):
    state = request.app.state
    try:
        async with state.writer, state.sessions.begin() as db:
            agent = await db.get(Agent, data.agent_id)
            host = agent.hostname if agent else data.agent_id
            criticality = agent.criticality if agent else 3
            result, views = await ingest_live(
                db, state.client, data.events, host, criticality
            )
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    for start in range(0, len(views), 100):
        publish(state, {"type": "telemetry", "events": views[start : start + 100]})
    if result["inserted"]:
        notify(request)
    return result


@api.post("/v1/agent/heartbeat", dependencies=[Depends(agent_access)])
async def heartbeat(request: Request, data: Heartbeat):
    state = request.app.state
    async with state.writer, state.sessions.begin() as db:
        result = await agents.heartbeat(db, data)
    publish(state, {"type": "host", "agent": result["summary"]})
    return {"commands": result["commands"]}


@api.post(
    "/v1/agent/commands/{command_id}/result", dependencies=[Depends(agent_access)]
)
async def command_result(command_id: ID, request: Request, data: CommandResult):
    state = request.app.state
    async with state.writer, state.sessions.begin() as db:
        command = await agents.report_result(db, data.agent_id, command_id, data)
        view = agents.command_view(command)
    publish(state, {"type": "command", "command": view})
    return view


@api.get("/v1/agents")
async def list_agents(user: User, db: Database):
    return {"agents": await agents.overview(db)}


@api.get("/v1/agents/{agent_id}")
async def agent_detail(agent_id: AgentPath, user: User, db: Database):
    return await agents.detail(db, agent_id)


@api.post("/v1/agents/{agent_id}/commands")
async def request_command(
    agent_id: AgentPath, request: Request, user: User, data: CommandRequest
):
    state = request.app.state
    async with state.writer, state.sessions.begin() as db:
        command = await agents.enqueue(db, agent_id, data, user.username)
        view = agents.command_view(command)
    publish(state, {"type": "command", "command": view})
    return view


async def get_incident(db, incident_id: int):
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(404, "Incidente não encontrado.")
    return incident


@api.get("/incidents/{incident_id}")
async def details(incident_id: ID, db: Database, user: User):
    item = await get_incident(db, incident_id)
    return {
        **queries.incident_info(item),
        "alerts": await queries.alerts(db, incident_id),
    }


@api.patch("/incidents/{incident_id}")
async def change_status(
    incident_id: ID, request: Request, user: User, data: StatusChange
):
    state = request.app.state
    async with state.writer, state.sessions.begin() as db:
        item = await get_incident(db, incident_id)
        item.status = data.status
    notify(request)
    return queries.incident_info(item)


@api.post("/incidents/{incident_id}/reports")
async def generate(incident_id: ID, request: Request, user: User):
    state = request.app.state
    async with state.writer, state.sessions.begin() as db:
        incident = await get_incident(db, incident_id)
        report = reports.snapshot(incident, await queries.alerts(db, incident_id))
        db.add(report)
    notify(request)
    return queries.report_info(report)


@api.get("/reports/{report_id}")
async def export(
    report_id: ID,
    db: Database,
    user: User,
    format: Literal["json", "pdf", "md"] = "json",
):
    item = await db.get(Report, report_id)
    if item is None:
        raise HTTPException(404, "Relatório não encontrado.")
    data = {**queries.report_info(item), **item.detail}
    if format == "json":
        return data
    if format == "pdf":
        content = await run_in_threadpool(reports.pdf, data)
        media = "application/pdf"
    else:
        content = reports.markdown(data)
        media = "text/markdown"
    headers = {
        "Content-Disposition": f'attachment; filename="mahoraga-{item.id}.{format}"'
    }
    return Response(content, media_type=media, headers=headers)


@app.websocket("/ws/telemetry")
async def telemetry(ws: WebSocket):
    """Live host telemetry. The first message authenticates, so the JWT stays out of URLs."""
    await ws.accept()
    state = ws.app.state
    try:
        first = await asyncio.wait_for(ws.receive_json(), timeout=10)
        principal = state.accounts.verify(str(first.get("token", "")))
    except Exception:  # Malformed or unauthenticated handshakes are closed alike.
        with suppress(Exception):
            await ws.close(code=4401)
        return
    queue: asyncio.Queue = asyncio.Queue(maxsize=256)
    state.channels.add(queue)
    try:
        async with state.sessions() as db:
            hosts = await agents.overview(db)
        await ws.send_json({"type": "ready", "username": principal.username})
        await ws.send_json({"type": "hosts", "agents": hosts})
        while time.time() < principal.exp:
            try:
                item = await asyncio.wait_for(queue.get(), timeout=15)
            except TimeoutError:
                item = {"type": "ping"}
            await ws.send_json(item)
        await ws.close(code=4401)
    except (WebSocketDisconnect, RuntimeError, OSError):
        pass  # The client left. The queue is removed below.
    finally:
        state.channels.discard(queue)


app.include_router(api)
