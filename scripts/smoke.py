"""Testa a pilha local com telemetria real: o agente nativo deste host envia dados ao backend.

Requer a pilha em execução (docker compose ou scripts/dev.py) e o .env com AGENT_TOKEN.
O teste inicia agent/mahoraga_agent.py, espera o host aparecer online e confere que os
coletores e o inventário de processos vieram do sistema. Não cria alertas nem incidentes.
"""

import argparse
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "agent" / "mahoraga_agent.py"
WAIT_SECONDS = 120


def check(condition, message: str):
    if not condition:
        raise RuntimeError(message)


def settings() -> dict:
    """Values come from the environment first, then from .env. They are never printed."""
    values = {}
    env = ROOT / ".env"
    if env.is_file():
        for line in env.read_text("utf-8-sig").splitlines():
            key, _, value = line.partition("=")
            if key.strip() in ("ADMIN_PASSWORD", "AGENT_TOKEN"):
                values[key.strip()] = value.strip().strip("\"'")
    result = {}
    for key in ("ADMIN_PASSWORD", "AGENT_TOKEN"):
        result[key] = os.getenv(key) or values.get(key) or ""
        check(result[key], f"Defina {key} no ambiente ou no .env local.")
    return result


def login(client: httpx.Client, password: str) -> dict:
    result = client.post(
        "/api/auth/login", json={"username": "admin", "password": password}
    )
    result.raise_for_status()
    return {"Authorization": f"Bearer {result.json()['access_token']}"}


def wait_for_host(client: httpx.Client, headers: dict) -> dict:
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        agents = client.get("/api/v1/agents", headers=headers).json()["agents"]
        for agent in agents:
            if agent["online"] and agent["collectors"].get("processos") == "ok":
                return client.get(f"/api/v1/agents/{agent['id']}", headers=headers).json()
        time.sleep(2)
    raise RuntimeError("Nenhum host online enviou telemetria dentro do prazo.")


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    args = parser.parse_args()
    url = urlsplit(args.base_url)
    check(
        url.scheme in ("http", "https")
        and url.hostname in {"127.0.0.1", "localhost", "::1"}
        and not (url.username or url.password or url.fragment or url.query),
        "Use uma URL local da pilha.",
    )
    secrets_in_env = settings()
    with httpx.Client(base_url=args.base_url, trust_env=False, timeout=30) as client:
        bad = client.post(
            "/api/v1/ingest/live",
            json={"agent_id": "smoke-check-0001", "events": [{"event_type": "os_event"}]},
        )
        check(bad.status_code == 401, "Ingestão aceitou requisição sem token do agente.")
        wrong = client.post(
            "/api/v1/ingest/live",
            headers={"Authorization": "Bearer " + secrets.token_hex(32)},
            json={"agent_id": "smoke-check-0001", "events": [{"event_type": "os_event"}]},
        )
        check(wrong.status_code == 401, "Ingestão aceitou token do agente inválido.")
        print("OK  Ingestão recusa requisições sem o token do agente")

        headers = login(client, secrets_in_env["ADMIN_PASSWORD"])
        overview = client.get("/api/overview", headers=headers).json()
        check(overview["agent_ingest"] is True, "Ingestão do agente desativada no backend.")
        print("OK  Login e backend com ingestão do agente ativa")

        # The agent's log lives outside the watched folder. Windows can keep a handle open
        # for a moment after the process exits, so cleanup errors must not fail the test.
        with (
            tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as workdir,
            tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as logdir,
        ):
            log_path = Path(logdir) / "agent.log"
            env = {
                **os.environ,
                "MAHORAGA_URL": args.base_url,
                "AGENT_TOKEN": secrets_in_env["AGENT_TOKEN"],
                "MAHORAGA_HEARTBEAT_SECONDS": "3",
                "MAHORAGA_FLUSH_SECONDS": "1",
                "MAHORAGA_WATCH_DIRS": workdir,
            }
            with log_path.open("w", encoding="utf-8") as log:
                child = subprocess.Popen(
                    [sys.executable, str(AGENT)],
                    cwd=ROOT,
                    env=env,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
                try:
                    detail = wait_for_host(client, headers)
                finally:
                    child.terminate()
                    try:
                        child.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
            check(detail["process_count"] > 0 and detail["processes"], "Inventário de processos vazio.")
            check(
                any(p.get("exe") or p.get("name") for p in detail["processes"]),
                "Processos sem identificação do sistema.",
            )
            print(
                f"OK  Host {detail['hostname']} online com {detail['process_count']} processos reais"
            )
            print(f"OK  Coletores: {', '.join(sorted(detail['collectors']))}")


if __name__ == "__main__":
    try:
        run()
    except (RuntimeError, httpx.HTTPError, KeyError, ValueError) as exc:
        raise SystemExit(f"Teste interrompido. {exc}") from None
