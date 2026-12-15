"""Host registry, live inventory and audited response commands."""

from datetime import UTC, datetime, timedelta

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .database import Agent, AgentCommand, aware, iso
from .schemas import CommandRequest, CommandResult, Heartbeat

# Heartbeats arrive every 10 s. Three missed beats mark the host as offline.
ONLINE_FOR = timedelta(seconds=45)
COMMAND_TTL = timedelta(minutes=5)


def now() -> datetime:
    return datetime.now(UTC)


def is_online(agent: Agent, current: datetime) -> bool:
    return current - aware(agent.last_seen) <= ONLINE_FOR


def summary(agent: Agent, current: datetime) -> dict:
    return {
        "id": agent.id,
        "hostname": agent.hostname,
        "os": agent.os,
        "ip": agent.ip,
        "version": agent.version,
        "online": is_online(agent, current),
        "first_seen": iso(agent.first_seen),
        "last_seen": iso(agent.last_seen),
        "criticality": agent.criticality,
        "response_enabled": agent.response_enabled,
        "cpu_percent": agent.cpu_percent,
        "memory_percent": agent.memory_percent,
        "process_count": agent.process_count,
        "socket_count": agent.socket_count,
        "collectors": agent.collectors,
    }


def command_view(command: AgentCommand) -> dict:
    return {
        "id": command.id,
        "agent_id": command.agent_id,
        "action": command.action,
        "status": command.status,
        "result": command.result,
        "pid": command.payload.get("pid"),
        "process": command.payload.get("process", ""),
        "requested_by": command.requested_by,
        "created_at": iso(command.created_at),
        "updated_at": iso(command.updated_at),
    }


async def heartbeat(db: AsyncSession, data: Heartbeat) -> dict:
    current = now()
    agent = await db.get(Agent, data.agent_id)
    if agent is None:
        agent = Agent(id=data.agent_id, first_seen=current, last_seen=current)
        db.add(agent)
    agent.hostname = data.hostname
    agent.os = data.os
    agent.ip = data.ip
    agent.version = data.agent_version
    agent.criticality = data.criticality
    agent.response_enabled = data.response_enabled
    agent.cpu_percent = data.cpu_percent
    agent.memory_percent = data.memory_percent
    agent.process_count = data.process_count
    agent.socket_count = data.socket_count
    agent.collectors = data.collectors
    agent.last_seen = current
    agent.snapshot = {
        "processes": [item.model_dump() for item in data.processes],
        "sockets": [item.model_dump() for item in data.sockets],
    }
    pending = await db.scalars(
        select(AgentCommand)
        .where(AgentCommand.agent_id == agent.id, AgentCommand.status == "pending")
        .order_by(AgentCommand.id)
    )
    commands = []
    for command in pending:
        command.updated_at = current
        if current - aware(command.created_at) > COMMAND_TTL:
            command.status = "expired"
            continue
        command.status = "sent"
        commands.append(
            {"id": command.id, "action": command.action, **command.payload}
        )
    return {"commands": commands, "summary": summary(agent, current)}


async def report_result(
    db: AsyncSession, agent_id: str, command_id: int, data: CommandResult
) -> AgentCommand:
    command = await db.get(AgentCommand, command_id)
    if command is None or command.agent_id != agent_id:
        raise HTTPException(404, "Comando não encontrado.")
    if command.status in ("done", "failed", "expired"):
        return command
    command.status = data.status
    command.result = data.message[:512]
    command.updated_at = now()
    return command


async def detail(db: AsyncSession, agent_id: str) -> dict:
    agent = await db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(404, "Agente não encontrado.")
    commands = await db.scalars(
        select(AgentCommand)
        .where(AgentCommand.agent_id == agent_id)
        .order_by(AgentCommand.id.desc())
        .limit(20)
    )
    snapshot = agent.snapshot or {}
    return {
        **summary(agent, now()),
        "processes": snapshot.get("processes", []),
        "sockets": snapshot.get("sockets", []),
        "commands": [command_view(command) for command in commands],
    }


async def overview(db: AsyncSession) -> list[dict]:
    current = now()
    agents = await db.scalars(select(Agent).order_by(Agent.last_seen.desc()))
    return [summary(agent, current) for agent in agents]


async def enqueue(
    db: AsyncSession, agent_id: str, data: CommandRequest, username: str
) -> AgentCommand:
    agent = await db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(404, "Agente não encontrado.")
    current = now()
    if not agent.response_enabled:
        raise HTTPException(
            409,
            "Este endpoint não aceita respostas. Ative MAHORAGA_ALLOW_RESPONSE no agente.",
        )
    if not is_online(agent, current):
        raise HTTPException(409, "Agente offline. Aguarde a reconexão do host.")
    command = AgentCommand(
        agent_id=agent_id,
        action=data.action,
        payload={
            "pid": data.pid,
            "create_time": data.create_time,
            "process": data.process,
        },
        status="pending",
        result="",
        requested_by=username,
        created_at=current,
        updated_at=current,
    )
    db.add(command)
    await db.flush()
    return command
