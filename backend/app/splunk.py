"""Export searches from Splunk and forward normalized telemetry to HEC."""

import asyncio
import json
import os
import re
from datetime import datetime
from urllib.parse import urlsplit

import httpx

from .ingest import MAX_BYTES, MAX_EVENTS, normalize

_LOCAL = {"127.0.0.1", "::1", "localhost"}
_FILTERS = {
    "index": r"\*|[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}",
    "host": r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,127}",
    "sourcetype": r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,127}",
    "earliest": r"-[1-9][0-9]{0,4}[smhd]",
}


class SplunkError(RuntimeError):
    """Integration failure. Never surface the provider's body or credentials."""


def _endpoint(hec: bool) -> tuple[str, str]:
    name = "SPLUNK_HEC" if hec else "SPLUNK"
    url = os.getenv(f"{name}_URL", "").strip().rstrip("/")
    token = os.getenv(f"{name}_TOKEN", "").strip()
    try:
        parsed = urlsplit(url)
        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.query
            or parsed.fragment
            or not token
            or not re.fullmatch(r"[!-~]+", token)
            or (
                parsed.scheme != "https"
                and not (parsed.scheme == "http" and parsed.hostname in _LOCAL)
            )
        ):
            raise ValueError
        # Force validation of port syntax at startup of a request.
        if parsed.port == 0:
            raise ValueError
    except ValueError:
        raise SplunkError(f"Confira a URL e o token de {name} no ambiente.") from None
    if not hec:
        url += "/services/search/v2/jobs/export"
    return url, f"{'Splunk' if hec else 'Bearer'} {token}"


def status() -> dict[str, bool]:
    try:
        _endpoint(False)
        _endpoint(True)
    except SplunkError:
        return {"configured": False}
    return {"configured": True}


def _search(query: str) -> tuple[str, int]:
    """Build a read-only search from a small grammar, never interpolate raw SPL."""
    error = "Consulta inválida. Exemplo: search index=main earliest=-24h | head 100"
    if len(query) > 1024 or any(c in query for c in "\r\n\0"):
        raise ValueError(error)
    search, separator, tail = query.strip().partition("|")
    words = search.split()
    if not words or words[0].lower() != "search":
        raise ValueError(error)
    clauses = {}
    for word in words[1:]:
        key, _, value = word.partition("=")
        key = key.lower()
        if (
            key in clauses
            or key not in _FILTERS
            or not re.fullmatch(_FILTERS[key], value)
        ):
            raise ValueError(error)
        clauses[key] = value
    if "index" not in clauses:
        raise ValueError(error)
    limit = 100
    if separator:
        head = re.fullmatch(r"head\s+([1-9][0-9]{0,2})", tail.strip(), re.IGNORECASE)
        if not head or int(head[1]) > MAX_EVENTS:
            raise ValueError(f"Use head com um limite de 1 a {MAX_EVENTS}.")
        limit = int(head[1])
    filters = " ".join(f"{key}={value}" for key, value in clauses.items())
    return f"search {filters} | head {limit}", limit


async def _post(hec: bool, **kwargs) -> bytes:
    url, auth = _endpoint(hec)
    headers = {"Authorization": auth, "Accept-Encoding": "identity"}
    if hec:
        headers["Content-Type"] = "application/json"
    verify = os.getenv("SPLUNK_VERIFY_TLS", "true").lower() not in {"false", "0"}
    try:
        async with (
            asyncio.timeout(35),
            httpx.AsyncClient(verify=verify, trust_env=False, timeout=30) as client,
            client.stream("POST", url, headers=headers, **kwargs) as response,
        ):
            if not response.is_success:
                raise SplunkError(
                    f"Splunk retornou HTTP {response.status_code}. Confira a configuração."
                )
            data = bytearray()
            async for chunk in response.aiter_bytes(chunk_size=65536):
                if len(data) + len(chunk) > MAX_BYTES:
                    raise SplunkError(
                        "Resposta do Splunk excede 5 MiB. Reduza a consulta."
                    )
                data.extend(chunk)
            return bytes(data)
    except (httpx.HTTPError, httpx.InvalidURL, TimeoutError):
        raise SplunkError(
            "Falha na conexão com o Splunk. Verifique a URL, a rede e o TLS."
        ) from None


async def pull(query: str) -> list[dict]:
    search, limit = _search(query)
    data = await _post(False, data={"search": search, "output_mode": "json"})
    rows = []
    try:
        for line in data.splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            if not isinstance(entry, dict):
                raise TypeError
            for message in entry.get("messages", []):
                if not isinstance(message, dict) or message.get("type") in {
                    "ERROR",
                    "FATAL",
                }:
                    raise SplunkError("O Splunk recusou a consulta SPL.")
            if entry.get("preview"):
                continue
            batch = [entry["result"]] if "result" in entry else entry.get("results", [])
            if not isinstance(batch, list) or len(rows) + len(batch) > limit:
                raise ValueError
            if not all(isinstance(record, dict) for record in batch):
                raise TypeError
            rows.extend(batch)
    except (ValueError, TypeError, RecursionError):
        raise SplunkError("Formato inválido na resposta de busca do Splunk.") from None
    return rows


async def send_hec(events: list[dict]) -> int:
    if not 1 <= len(events) <= MAX_EVENTS:
        raise ValueError(f"Envie de 1 a {MAX_EVENTS} eventos.")
    envelopes = []
    for row in events:
        event = normalize(row)
        event.pop("_timestamp_inferred", None)
        item = {
            "event": event,
            "time": datetime.fromisoformat(event["timestamp"]).timestamp(),
            "source": "mahoraga",
            "sourcetype": event["source"],
        }
        if event["host"]:
            item["host"] = event["host"]
        envelopes.append(json.dumps(item, ensure_ascii=False))
    body = "\n".join(envelopes).encode("utf-8")
    if len(body) > MAX_BYTES:
        raise ValueError("Lote HEC excede 5 MiB.")
    response = await _post(True, content=body)
    try:
        status = json.loads(response)
    except (ValueError, RecursionError):
        raise SplunkError("Resposta HEC inválida.") from None
    if not isinstance(status, dict) or status.get("code") != 0:
        raise SplunkError("O HEC recusou o lote.")
    return len(envelopes)
