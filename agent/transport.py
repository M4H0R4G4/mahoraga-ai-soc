"""Cliente HTTP do agente, só com a biblioteca padrão.

Ignora proxies do sistema: o backend do Mahoraga é local por padrão, e um proxy
configurado no Windows poderia desviar a telemetria.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

USER_AGENT = "mahoraga-agent"


class ApiError(RuntimeError):
    def __init__(self, status: int, detail: str):
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status
        self.detail = detail


def _detail(error: urllib.error.HTTPError) -> str:
    try:
        raw = error.read(2048).decode("utf-8", "replace")
    except OSError:
        raw = ""
    try:
        parsed = json.loads(raw)
    except ValueError:
        return (raw or str(error.reason))[:200]
    message = parsed.get("detail", raw) if isinstance(parsed, dict) else raw
    return str(message)[:200]


class Api:
    def __init__(self, base_url: str, token: str, timeout: float = 15.0):
        self._base = base_url.rstrip("/")
        self._token = token
        self._timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def post(self, path: str, payload: dict) -> dict:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        request = urllib.request.Request(
            self._base + path,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._token}",
                "User-Agent": USER_AGENT,
            },
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            raise ApiError(error.code, _detail(error)) from None
        return json.loads(raw) if raw else {}
