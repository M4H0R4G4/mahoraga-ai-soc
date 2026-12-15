"""Validação e normalização da telemetria enviada pelo agente nativo do host.

Os eventos do agente usam o mesmo contrato normalizado dos logs importados,
acrescido dos campos de endpoint que o motor e a investigação consomem. O
campo de prioridade decide o caminho: candidatos são gravados e classificados;
rotineiros aparecem apenas na telemetria ao vivo e não entram no histórico.
"""

import re
from datetime import UTC, datetime

from .ingest import _clean, _integer, _ip, _utc, enrich_address

EVENT_TYPES = frozenset(
    {
        "process_create",
        "network_connection",
        "logon_failure",
        "logon_success",
        "privilege_assignment",
        "service_install",
        "script_block",
        "persistence_change",
        "scheduled_task_change",
        "account_change",
        "sudo_command",
        "file_burst",
        "file_entropy",
        "sysmon_process",
        "sysmon_network",
        "sysmon_registry",
        "sysmon_remote_thread",
        "sysmon_file",
        "os_event",
    }
)
# Mantido em sincronia com INDICATORS em ai_engine/telemetry.py.
INDICATORS = frozenset(
    {
        "encoded_command",
        "download_cradle",
        "suspicious_parent",
        "temp_execution",
        "user_writable_path",
        "unexpected_network",
        "c2_port",
        "beaconing",
        "connection_spike",
        "failed_logon",
        "special_privileges",
        "sudo_shell",
        "service_install",
        "persistence_change",
        "scheduled_task_change",
        "account_change",
        "remote_thread",
        "mass_file_change",
        "high_entropy",
        "ransom_extension",
        "remote_service",
        "large_outbound",
        "suspicious_script",
    }
)
PRIORITIES = frozenset({"candidate", "routine"})
SHA256 = re.compile(r"[0-9a-f]{64}")


def _text(row: dict, key: str, limit: int) -> str:
    value = row.get(key)
    if value is None or value == "":
        return ""
    return _clean(value, limit, key)


def _number(row: dict, key: str, lower: int, upper: int, default: int) -> int:
    if row.get(key) in (None, ""):
        return default
    return _integer(row[key], key, lower, upper)


def normalize_live(row: object, host: str, criticality: int) -> tuple[dict, str]:
    """Return the normalized event and its routing priority."""
    if not isinstance(row, dict):
        raise ValueError("Cada evento do agente precisa ser um objeto.")
    event_type = _text(row, "event_type", 64) or "os_event"
    if event_type not in EVENT_TYPES:
        raise ValueError(f"Tipo de evento não suportado: {event_type[:40]}.")
    priority = _text(row, "priority", 16) or "routine"
    if priority not in PRIORITIES:
        raise ValueError("Prioridade de evento inválida.")
    tags = row.get("indicators") or []
    ancestors = row.get("ancestors") or []
    if not isinstance(tags, list) or len(tags) > 24:
        raise ValueError("Lista de indicadores inválida.")
    if not isinstance(ancestors, list) or len(ancestors) > 8:
        raise ValueError("Lista de ancestrais inválida.")
    digest = _text(row, "sha256", 64).lower()
    if digest and not SHA256.fullmatch(digest):
        raise ValueError("SHA-256 inválido no evento do agente.")
    src_ip = _ip(row.get("src_ip") or "", "src_ip")
    dst_ip = _ip(row.get("dst_ip") or "", "dst_ip")
    message = _text(row, "message", 4096) or _text(row, "process", 128) or event_type
    timestamp = row.get("timestamp")
    geo, reputation = enrich_address(dst_ip or src_ip)
    data = {
        "timestamp": _utc(timestamp) if timestamp else datetime.now(UTC).isoformat(),
        "source": "endpoint",
        "host": _text(row, "host", 128) or host,
        "user": _text(row, "user", 128),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "port": _number(row, "port", 0, 65535, 0),
        "bytes": _number(row, "bytes", 0, 2**63 - 1, 0),
        "count": _number(row, "count", 1, 10**9, 1),
        "criticality": _number(row, "criticality", 1, 5, criticality),
        "action": _text(row, "action", 128),
        "message": message,
        "geo": geo,
        "reputation": reputation,
        "event_type": event_type,
        "pid": _number(row, "pid", 0, 2**31 - 1, 0),
        "ppid": _number(row, "ppid", 0, 2**31 - 1, 0),
        "process": _text(row, "process", 128),
        "parent_name": _text(row, "parent_name", 128),
        "image_path": _text(row, "image_path", 4096),
        "sha256": digest,
        "command_line": _text(row, "command_line", 4096),
        "script_block": _text(row, "script_block", 4096),
        "ancestors": [_clean(a, 128, "ancestors") for a in ancestors if a],
        "indicators": [tag for tag in tags if tag in INDICATORS],
    }
    return data, priority


def view(data: dict, priority: str) -> dict:
    """Small projection sent to the live dashboard. Routine events are never stored."""
    return {
        "timestamp": data["timestamp"],
        "priority": priority,
        "event_type": data["event_type"],
        "host": data["host"],
        "user": data["user"],
        "process": data["process"],
        "pid": data["pid"],
        "parent_name": data["parent_name"],
        "message": data["message"][:300],
        "indicators": data["indicators"],
        "sha256": data["sha256"],
    }
