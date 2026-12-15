"""Bounded, deterministic parsers for uploads and SIEM telemetry."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

MAX_EVENTS = 500
MAX_BYTES = 5 * 1024 * 1024
SOURCES = ("auto", "siem", "firewall", "endpoint")

_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".lower().split()
_SYSLOG = re.compile(
    r"^(?:<(?P<priority>\d{1,3})>)?(?P<version>1 )?"
    r"(?P<ts>[A-Za-z]{3}\s{1,3}\d{1,2} \d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*|-)\s+"
    r"(?P<host>\S+)\s+(?P<body>.+)$"
)
_PAIR = re.compile(r'(?:^|[\s\[])([a-zA-Z_][.\w-]{0,63})=(?:"([^"]*)"|([^\s\]]+))')
_INVALID = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")
_SSH = re.compile(
    r"\b(Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(\S{1,128}) from ([0-9a-f.:]{2,45})\b",
    re.IGNORECASE,
)


def _clean(value: object, limit: int, field: str) -> str:
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise ValueError(f"Valor inválido no campo {field}.")  # noqa: TRY004 - invalid user data
    text = _INVALID.sub(" ", str(value)).strip().replace("<", "‹").replace(">", "›")
    if len(text) > limit:
        raise ValueError(f"Campo {field} excede {limit} caracteres.")
    return text


def _ip(value: object, field: str) -> str:
    text = _clean(value, 45, field)
    if not text or text == "-":
        return ""
    try:
        if "%" in text:  # No interface/zone IDs in the canonical address.
            raise ValueError
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ValueError(f"Endereço inválido em {field}.") from None


def enrich_address(ip: str) -> tuple[str, str]:
    """Local enrichment only. No place or reputation is invented for public addresses."""
    if not ip:
        return "", "Desconhecida"
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return "Host local", "Interna"
    if addr.is_private and not addr.is_reserved and not addr.is_multicast:
        return "Rede local", "Interna"
    return "Externo, sem consulta", "Não avaliada"


def _integer(value: object, field: str, lower: int, upper: int) -> int:
    text = _clean(value, 20, field)
    if not text.isdecimal() or not lower <= int(text) <= upper:
        raise ValueError(f"Campo {field} deve ser inteiro entre {lower} e {upper}.")
    return int(text)


def _utc(value: object) -> str:
    text = _clean(value, 64, "timestamp")
    try:
        if re.fullmatch(r"\d{1,13}(?:\.\d+)?", text):
            epoch = float(text)
            result = datetime.fromtimestamp(epoch / (1000 if epoch >= 1e11 else 1), UTC)
        elif text[:3].lower() in _MONTHS:
            month, day, hms = text.split()
            now = datetime.now(UTC)
            result = datetime(
                now.year,
                _MONTHS.index(month.lower()) + 1,
                int(day),
                *map(int, hms.split(":")),
                tzinfo=UTC,
            )
            # RFC 3164 has no year. Handle logs from Dec imported in Jan.
            if result > now + timedelta(days=1):
                result = result.replace(year=now.year - 1)
        else:
            result = datetime.fromisoformat(text)
            if result.tzinfo is None:
                result = result.replace(tzinfo=UTC)
        return result.astimezone(UTC).isoformat()
    except (OverflowError, OSError, ValueError, TypeError):
        raise ValueError("Data inválida. Use ISO 8601, Unix ou data Syslog.") from None


def _syslog(line: str) -> dict:
    header = _SYSLOG.fullmatch(line.strip())
    if not header or int(header["priority"] or 0) > 191:
        raise ValueError("Cabeçalho Syslog inválido.")
    body = header["body"]
    if header["version"]:
        parts = body.split(maxsplit=3)
        if len(parts) < 4:
            raise ValueError("Cabeçalho RFC 5424 incompleto.")
        app, _, _, content = parts
        body = f"{app}: {content.removeprefix('- ')}"
    return {"timestamp": header["ts"], "host": header["host"], "message": body}


def _json_rows(text: str) -> list:
    try:
        payload = json.loads(text)
    except ValueError:
        payload = []
        for line_no, line in enumerate(io.StringIO(text), start=1):
            if not line.strip():
                continue
            try:
                payload.append(json.loads(line))
            except ValueError:
                raise ValueError(f"JSON inválido na linha {line_no}.") from None
            if len(payload) > MAX_EVENTS:
                raise ValueError(f"O máximo é {MAX_EVENTS} eventos por lote.") from None
    if isinstance(payload, dict):
        for key in ("events", "results"):
            if key in payload:
                return payload[key]
        return [payload]
    return payload


def _csv_rows(text: str) -> list[dict]:
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    header = [h.strip().lower() for h in next(reader, [])]
    if (
        not header
        or len(header) > 128
        or len(set(header)) != len(header)
        or any(not name or len(name) > 128 for name in header)
    ):
        raise ValueError("Cabeçalho CSV ausente, repetido ou inválido.")
    rows = []
    for row in reader:
        if not row:
            continue
        if len(row) != len(header):
            raise ValueError(f"Colunas inconsistentes na linha {reader.line_num}.")
        rows.append(dict(zip(header, row, strict=True)))
        if len(rows) > MAX_EVENTS:
            raise ValueError(f"O máximo é {MAX_EVENTS} eventos por lote.") from None
    return rows


def parse_file(filename: str, content: bytes, source: str = "auto") -> list[dict]:
    """Decode a bounded upload. The same normalize() stage serves every source."""
    if source not in SOURCES:
        raise ValueError("Fonte de telemetria inválida.")
    if len(content) > MAX_BYTES:
        raise ValueError("O arquivo excede 5 MiB.")
    ext = Path(filename).suffix.lower()
    try:
        text = content.decode("utf-8-sig")
        if ext in {".json", ".jsonl", ".ndjson"}:
            rows = _json_rows(text)
        elif ext == ".csv":
            rows = _csv_rows(text)
        elif ext in {".syslog", ".log", ".txt"}:
            rows = []
            for i, line in enumerate(io.StringIO(text), 1):
                if line.strip():
                    try:
                        rows.append(_syslog(line))
                    except ValueError as exc:
                        raise ValueError(f"Linha {i}. {exc}") from None
                if len(rows) > MAX_EVENTS:
                    raise ValueError(
                        f"O máximo é {MAX_EVENTS} eventos por lote."
                    ) from None
        else:
            raise ValueError("Formato não suportado. Use JSON, CSV ou Syslog.")
    except (UnicodeDecodeError, csv.Error, RecursionError):
        raise ValueError(
            "Conteúdo inválido. Confira o formato e a codificação UTF-8."
        ) from None
    if not isinstance(rows, list) or not rows or len(rows) > MAX_EVENTS:
        raise ValueError(f"O lote deve conter de 1 a {MAX_EVENTS} eventos.")
    if any(not isinstance(row, dict) for row in rows):
        raise ValueError("Cada evento precisa ser um objeto.")
    return rows


def _flatten(row: dict, prefix: str = "", depth: int = 0) -> dict:
    """Accept both dotted ECS keys and nested objects, bounding nesting."""
    if depth > 8 or len(row) > 256:
        raise ValueError("Estrutura de evento muito complexa.")
    fields = {}
    for key, value in row.items():
        name = prefix + str(key).strip().lower()
        if len(name) > 256:
            raise ValueError("Nome de campo muito longo.")
        if isinstance(value, dict):
            fields.update(_flatten(value, name + ".", depth + 1))
        elif value not in (None, "", "-"):
            fields[name] = value
    return fields


def _unwrap(row: dict) -> dict:
    """Normalize Splunk search results, raw JSON, HEC and plain syslog bodies."""
    row = row.get("result", row) if isinstance(row.get("result"), dict) else row
    fields = _flatten(row)
    event = row.get("event")
    if isinstance(event, dict) and any(
        k in event for k in ("message", "host", "src_ip", "action", "_raw")
    ):
        fields.update(_flatten(event))
    raw = row.get("_raw", event if isinstance(event, str) else None)
    if isinstance(raw, str) and raw:
        if raw.lstrip().startswith("{"):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    fields.update(_flatten(obj))
            except (ValueError, RecursionError):
                pass  # _raw can also contain text with braces.
        elif _SYSLOG.fullmatch(raw.strip()):
            fields.update(_flatten(_syslog(raw)))
        fields.setdefault("message", raw)
    message = fields.get("message", fields.get("msg", ""))
    if isinstance(message, str):
        if len(message) > 4096:
            raise ValueError("Campo message excede 4096 caracteres.")
        for key, quoted, plain in _PAIR.findall(message):
            fields.setdefault(key.lower(), quoted or plain)
    return fields


def _source(value: object, message: str) -> str:
    hint = _clean(value, 256, "source").lower()
    if hint in SOURCES[1:]:
        return hint
    text = f"{hint} {message}".lower()
    if re.search(
        r"\b(firewall|fortigate|pfsense|iptables|ufw|pan:traffic|panw)\b", text
    ):
        return "firewall"
    if re.search(r"\b(endpoint|sysmon|edr|wineventlog|sshd|windows)\b", text):
        return "endpoint"
    return "siem"


def _firewall(fields: dict, message: str) -> None:
    """Recognize common UFW/iptables prefixes and FortiGate counters."""
    outcome = re.search(
        r"\b(?:UFW )?(BLOCK|DROP|REJECT|DENY|ALLOW|ACCEPT)\b", message, re.IGNORECASE
    )
    if outcome and "event.action" not in fields:
        fields.setdefault("action", outcome[1].lower())
    if "len" in fields and "proto" in fields:
        fields.setdefault("network.bytes", fields["len"])
    if "policyaction" in fields:
        fields.setdefault("action", fields["policyaction"])


def _endpoint(fields: dict, message: str, code: str) -> None:
    """Preserve SSH peer identity and distinguish Windows logon/process records."""
    actions = {
        "4625": "Failed login",
        "4624": "Successful login",
        "4688": "Process creation",
        "1": "Process creation",
        "3": "Network connection",
    }
    if code in actions:
        fields.setdefault("activity", actions[code])
    match = _SSH.search(message)
    if match and "sshd" in message.lower():
        fields.setdefault("username", match[2])
        fields.setdefault("source_ip", match[3])
        fields.setdefault(
            "activity",
            "Failed login" if match[1].lower() == "failed" else "Successful login",
        )
        # A port following the address in an sshd line is the *client* port.
        # Never treat it as the destination service.


def normalize(row: dict, source: str = "auto") -> dict:
    if source not in SOURCES or not isinstance(row, dict):
        raise ValueError("Fonte ou evento inválido.")
    fields = _unwrap(row)

    def pick(*keys: str, default=""):
        return next((fields[k] for k in keys if k in fields), default)

    timestamp = pick(
        "timestamp", "@timestamp", "_time", "time", "utctime", "event.created"
    )
    message = _clean(
        pick(
            "message",
            "msg",
            "description",
            "log",
            "event.original",
            "event.description",
        ),
        4096,
        "message",
    )
    process = _clean(
        pick(
            "process.command_line",
            "winlog.event_data.commandline",
            "commandline",
            "command_line",
            "process.name",
            "winlog.event_data.image",
            "image",
            "process",
        ),
        4096,
        "process",
    )
    code = _clean(
        pick("eventcode", "eventid", "event.code", "winlog.event_id"), 16, "event.code"
    )
    if source == "auto":
        hint = pick("sourcetype", "source", "event.module", "event.provider")
        source = (
            "endpoint" if (code or process) and not hint else _source(hint, message)
        )
    if source == "firewall":
        _firewall(fields, message)
    elif source == "endpoint" or code:
        _endpoint(fields, message, code)
    action = _clean(
        pick("action", "event.action", "event.outcome", "verdict", "activity"),
        128,
        "action",
    )
    if process and process not in message:
        message = _clean(f"{message or action} {process}", 4096, "message")
    if not message and not action:
        raise ValueError("Evento sem mensagem, ação ou processo reconhecível.")
    src_ip = _ip(
        pick(
            "src_ip",
            "source.ip",
            "src",
            "srcip",
            "sourceip",
            "winlog.event_data.sourceip",
            "ipaddress",
            "winlog.event_data.ipaddress",
            "client.ip",
            "source_ip",
        ),
        "src_ip",
    )
    dst_ip = _ip(
        pick(
            "dst_ip",
            "destination.ip",
            "dst",
            "dest_ip",
            "dstip",
            "destinationip",
            "winlog.event_data.destinationip",
            "server.ip",
            "dest",
            "destination_ip",
        ),
        "dst_ip",
    )
    port = _integer(
        pick(
            "port",
            "dst_port",
            "dstport",
            "dpt",
            "destination.port",
            "destinationport",
            "winlog.event_data.destinationport",
            "dest_port",
            default=0,
        ),
        "port",
        0,
        65535,
    )
    if not message:
        message = f"{source} {action} {src_ip} {dst_ip} port {port}"
    geo, reputation = enrich_address(src_ip)
    result = {
        "timestamp": _utc(timestamp)
        if timestamp != ""
        else datetime.now(UTC).isoformat(),
        "source": source,
        "host": _clean(
            pick(
                "host.name",
                "host",
                "hostname",
                "computer",
                "computername",
                "device",
                "dvc",
                "agent.name",
            ),
            128,
            "host",
        ),
        "user": _clean(
            pick(
                "user.name",
                "user",
                "username",
                "targetusername",
                "winlog.event_data.targetusername",
                "account",
            ),
            128,
            "user",
        ),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "port": port,
        "bytes": _integer(
            pick(
                "bytes",
                "bytes_out",
                "sentbyte",
                "network.bytes",
                "source.bytes",
                default=0,
            ),
            "bytes",
            0,
            2**63 - 1,
        ),
        "count": _integer(
            pick("count", "attempts", "event_count", default=1), "count", 1, 10**9
        ),
        "criticality": _integer(
            pick("criticality", "asset_criticality", "host.criticality", default=3),
            "criticality",
            1,
            5,
        ),
        "action": action,
        "message": message,
        "geo": geo,
        "reputation": reputation,
    }
    if timestamp == "":
        result["_timestamp_inferred"] = True
    return result
