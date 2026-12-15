"""Agente nativo do Mahoraga AI SOC: coleta telemetria real deste host e envia ao backend.

O agente inicia toda a comunicação (HTTP de saída para o backend). O backend nunca se
conecta ao host. Execute com:  python agent/mahoraga_agent.py
Use --check para validar a configuração e os coletores sem enviar nada.
"""

from __future__ import annotations

import argparse
import logging
import platform
import socket
import sys
import threading

import psutil
from collectors.common import Buffer, Collector, Context, Inventory, Unavailable
from collectors.file_monitor import FileMonitor
from collectors.network_monitor import NetworkMonitor
from collectors.os_logs_monitor import OSLogsMonitor
from collectors.persistence_monitor import PersistenceMonitor
from collectors.process_monitor import ProcessMonitor
from config import ConfigError, Settings, load_or_create_agent_id, load_settings
from responder import execute
from transport import Api, ApiError

VERSION = "0.1.0"
INGEST_PATH = "/api/v1/ingest/live"
HEARTBEAT_PATH = "/api/v1/agent/heartbeat"
BATCH = 200
MAX_BACKOFF = 60.0
log = logging.getLogger("mahoraga.agent")


def build_collectors(ctx: Context) -> list[Collector]:
    return [
        ProcessMonitor(ctx),
        NetworkMonitor(ctx),
        OSLogsMonitor(ctx),
        PersistenceMonitor(ctx),
        FileMonitor(ctx),
    ]


def primary_ip() -> str:
    for addresses in psutil.net_if_addrs().values():
        for address in addresses:
            if address.family == socket.AF_INET and not address.address.startswith(
                ("127.", "169.254.")
            ):
                return address.address
    return ""


def build_heartbeat(agent_id: str, settings: Settings, ctx: Context) -> dict:
    processes, sockets, process_total, socket_total, status = ctx.inventory.snapshot()
    return {
        "agent_id": agent_id,
        "hostname": (socket.gethostname() or "host")[:128],
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})"[:160],
        "ip": primary_ip()[:45],
        "agent_version": VERSION,
        "response_enabled": settings.response_enabled,
        "criticality": settings.criticality,
        "cpu_percent": min(100.0, psutil.cpu_percent(interval=None)),
        "memory_percent": min(100.0, psutil.virtual_memory().percent),
        "process_count": process_total,
        "socket_count": socket_total,
        "collectors": {name: text[:120] for name, text in status.items()},
        "processes": processes,
        "sockets": sockets,
    }


def sender(
    stop: threading.Event, api: Api, agent_id: str, buffer: Buffer, settings: Settings
) -> None:
    """Drains the buffer in batches. Failed batches return to the buffer with backoff."""
    delay = settings.flush_interval
    while not stop.is_set():
        batch = buffer.take(BATCH)
        if not batch:
            stop.wait(settings.flush_interval)
            continue
        try:
            api.post(INGEST_PATH, {"agent_id": agent_id, "events": batch})
        except ApiError as error:
            if error.status == 422:
                log.warning(
                    "Backend recusou o lote (%s); reenviando evento a evento.",
                    error.detail,
                )
                _send_individually(api, agent_id, batch, buffer)
                delay = settings.flush_interval
            else:
                buffer.requeue(batch)
                delay = min(MAX_BACKOFF, max(delay, settings.flush_interval) * 2)
                log.warning("Envio recusado (HTTP %d): %s", error.status, error.detail)
        except OSError as error:
            buffer.requeue(batch)
            delay = min(MAX_BACKOFF, max(delay, settings.flush_interval) * 2)
            log.warning("Backend indisponível; eventos retidos (%s).", error)
        else:
            delay = settings.flush_interval
            if len(batch) == BATCH:
                continue
        stop.wait(delay)


def _send_individually(
    api: Api, agent_id: str, batch: list[dict], buffer: Buffer
) -> None:
    for index, event in enumerate(batch):
        try:
            api.post(INGEST_PATH, {"agent_id": agent_id, "events": [event]})
        except ApiError as error:
            if error.status != 422:
                buffer.requeue(batch[index:])
                return
            log.warning("Evento descartado pelo backend: %s", error.detail)
        except OSError:
            buffer.requeue(batch[index:])
            return


def heartbeat(
    stop: threading.Event, api: Api, agent_id: str, settings: Settings, ctx: Context
) -> None:
    """Sends the host status and runs response commands the analyst approved."""
    while not stop.is_set():
        try:
            reply = api.post(HEARTBEAT_PATH, build_heartbeat(agent_id, settings, ctx))
            for command in reply.get("commands") or []:
                _report_result(api, agent_id, command, execute(settings, command))
        except ApiError as error:
            log.warning("Heartbeat recusado (HTTP %d): %s", error.status, error.detail)
        except OSError as error:
            log.warning("Heartbeat sem resposta do backend (%s).", error)
        except Exception:  # noqa: BLE001 - the heartbeat must survive any single bad cycle
            log.exception("Falha no heartbeat; nova tentativa no próximo ciclo.")
        stop.wait(settings.heartbeat_interval)


def _report_result(
    api: Api, agent_id: str, command: dict, outcome: tuple[str, str]
) -> None:
    status, message = outcome
    log.info("Comando %s: %s (%s)", command.get("id"), status, message)
    try:
        api.post(
            f"/api/v1/agent/commands/{int(command['id'])}/result",
            {"agent_id": agent_id, "status": status, "message": message[:512]},
        )
    except (ApiError, OSError, KeyError, ValueError) as error:
        log.warning("Resultado do comando não enviado: %s", error)


def check(
    settings: Settings, agent_id: str, ctx: Context, collectors: list[Collector]
) -> int:
    print(f"Agente {VERSION} (id {agent_id})")
    print(f"Backend: {settings.server_url}")
    print(f"Resposta ativa: {'sim' if settings.response_enabled else 'não'}")
    print(f"Criticidade do host: {settings.criticality}")
    print("Diretórios monitorados:")
    for directory in settings.watch_dirs:
        print(f"  - {directory}")
    print("Coletores:")
    for collector in collectors:
        try:
            collector.tick()
            text = "ok"
        except Unavailable as error:
            text = f"indisponível: {error}"
        except Exception as error:  # noqa: BLE001 - report every collector, do not stop at one
            text = f"erro: {type(error).__name__}: {error}"
        print(f"  - {collector.name}: {text}")
    processes, sockets, process_total, socket_total, _ = ctx.inventory.snapshot()
    print(f"Processos: {process_total} ({len(processes)} no inventário)")
    print(f"Conexões: {socket_total} ({len(sockets)} no inventário)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mahoraga_agent", description="Agente nativo do Mahoraga AI SOC."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="valida a configuração e os coletores sem enviar dados",
    )
    parser.add_argument(
        "--version", action="version", version=f"mahoraga-agent {VERSION}"
    )
    args = parser.parse_args(argv)

    try:
        settings = load_settings()
    except ConfigError as error:
        print(f"Configuração inválida: {error}", file=sys.stderr)
        return 2
    level = getattr(logging, settings.log_level, logging.INFO)
    logging.basicConfig(
        level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )

    agent_id = load_or_create_agent_id(settings.state_dir)
    ctx = Context(settings, Buffer(), Inventory())
    collectors = build_collectors(ctx)
    if args.check:
        return check(settings, agent_id, ctx, collectors)

    if not settings.loopback and settings.server_url.startswith("http://"):
        log.warning(
            "MAHORAGA_URL usa HTTP sem TLS fora do loopback; o token viaja em texto claro."
        )
    api = Api(settings.server_url, settings.token)
    stop = threading.Event()
    threads = [
        threading.Thread(target=c.run, args=(stop,), name=c.name, daemon=True)
        for c in collectors
    ]
    threads.append(
        threading.Thread(
            target=sender,
            args=(stop, api, agent_id, ctx.buffer, settings),
            name="envio",
            daemon=True,
        )
    )
    threads.append(
        threading.Thread(
            target=heartbeat,
            args=(stop, api, agent_id, settings, ctx),
            name="heartbeat",
            daemon=True,
        )
    )
    log.info(
        "Agente %s iniciado (id %s) enviando para %s.",
        VERSION,
        agent_id,
        settings.server_url,
    )
    for thread in threads:
        thread.start()
    try:
        while not stop.wait(1.0):
            pass
    except KeyboardInterrupt:
        log.info("Encerrando o agente.")
    stop.set()
    for thread in threads:
        thread.join(timeout=5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
