"""Inicia o laboratório Mahoraga em loopback, sem Docker. Use Ctrl+C para sair.

O agente nativo do host é iniciado à parte: python agent/mahoraga_agent.py
"""

import argparse
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
PYTHON = sys.executable
VITE = ROOT / "frontend/node_modules/vite/bin/vite.js"
LOCAL_HTTP = build_opener(ProxyHandler({}))
REQUIRED = ("JWT_SECRET", "ADMIN_PASSWORD", "ANALYST_PASSWORD", "AGENT_TOKEN")
SPLUNK_KEYS = ("SPLUNK_URL", "SPLUNK_HEC_URL", "SPLUNK_TOKEN", "SPLUNK_HEC_TOKEN", "SPLUNK_VERIFY_TLS")


def settings():
    path = ROOT / ".env"
    if not path.is_file():
        raise RuntimeError("Crie o arquivo .env com python docker/init_env.py.")
    config = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip().isidentifier():
            config[key.strip()] = value.strip().strip("\"'")
    for key in REQUIRED:
        if not config.get(key):
            raise RuntimeError(f"Defina {key} no arquivo .env (python docker/init_env.py).")
    if len(config["AGENT_TOKEN"].encode()) < 32:
        raise RuntimeError("AGENT_TOKEN deve ter pelo menos 32 bytes.")
    return config


def stop(child):
    if child.poll() is not None:
        return
    if os.name == "nt":
        # The Windows venv launcher may spawn a second python.exe.
        try:
            child.send_signal(signal.CTRL_BREAK_EVENT)
            child.wait(timeout=4)
            return
        except (OSError, subprocess.TimeoutExpired):
            if child.poll() is None:
                subprocess.run(
                    ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
                    check=False,
                )
    else:
        child.terminate()
    try:
        child.wait(timeout=4)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def run(offset, check):
    config = settings()
    node = shutil.which("node")
    if not node or not VITE.is_file():
        raise RuntimeError("Instale o Node.js e execute npm ci --prefix frontend.")
    web, api, engine = (p + offset for p in (5173, 8000, 8001))
    for port in (web, api, engine):
        if not 1 <= port <= 65535:
            raise RuntimeError("Deslocamento de portas inválido.")
        with socket.socket() as sock:
            try:
                sock.bind((HOST, port))
            except OSError as exc:
                raise RuntimeError(f"Porta local {port} indisponível.") from exc

    # Don't pass database credentials, Splunk tokens, JWT keys or the agent token to Vite.
    secrets_in_file = set(config)
    base = {
        k: v
        for k, v in os.environ.items()
        if k not in secrets_in_file
        and k not in {"DATABASE_URL", "SPLUNK_TOKEN", "SPLUNK_HEC_TOKEN"}
    }
    engine_env = {
        "SOC_TIMEZONE": config.get("SOC_TIMEZONE", "America/Sao_Paulo"),
        "OPENBLAS_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
    }
    children = {}

    def launch(directory, port, env, command=None):
        module = "app.main:app" if directory == "backend" else "main:app"
        command = command or [PYTHON, "-m", "uvicorn", module, "--no-access-log"]
        children[directory] = subprocess.Popen(
            [*command, "--host", HOST, "--port", str(port)],
            cwd=ROOT / directory,
            env=base | env,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )

    def monitor():
        for name, child in children.items():
            if child.poll() is not None:
                raise RuntimeError(f"{name} encerrou com código {child.returncode}.")

    def wait_ready(port, path):
        url = f"http://{HOST}:{port}{path}"
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            monitor()
            try:
                with LOCAL_HTTP.open(url, timeout=2) as response:
                    if response.status == 200:
                        return
            except (URLError, OSError):
                pass
            time.sleep(0.25)
        raise RuntimeError(f"Tempo de inicialização excedido em {url}.")

    try:
        launch("ai_engine", engine, engine_env)
        wait_ready(engine, "/health")
        launch(
            "backend",
            api,
            {
                "JWT_SECRET": config["JWT_SECRET"],
                "ADMIN_PASSWORD": config["ADMIN_PASSWORD"],
                "ANALYST_PASSWORD": config["ANALYST_PASSWORD"],
                "AGENT_TOKEN": config["AGENT_TOKEN"],
                "DATABASE_URL": os.getenv(
                    "DATABASE_URL", "sqlite+aiosqlite:///./mahoraga-dev.db"
                ),
                "AI_ENGINE_URL": f"http://{HOST}:{engine}",
                # Splunk is optional: it is only configured when the .env defines it.
                **{key: config[key] for key in SPLUNK_KEYS if config.get(key)},
            },
        )
        wait_ready(api, "/api/health")
        launch(
            "frontend",
            web,
            {"API_PROXY": f"http://{HOST}:{api}"},
            [node, str(VITE), "--strictPort"],
        )
        wait_ready(web, "/")
        wait_ready(web, "/api/health")
        print(f"Mahoraga AI SOC disponível em http://{HOST}:{web}", flush=True)
        print(
            "Para monitorar este host: python agent/mahoraga_agent.py "
            f"(com MAHORAGA_URL=http://{HOST}:{web})",
            flush=True,
        )
        while not check:
            monitor()
            time.sleep(0.5)
    finally:
        for child in reversed(children.values()):
            stop(child)


def interrupted(_code, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Verifica os serviços e encerra."
    )
    parser.add_argument(
        "--port-offset", type=int, default=0, help="Desloca todas as portas locais."
    )
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupted)
    try:
        run(args.port_offset, args.check)
    except KeyboardInterrupt:
        print("Laboratório encerrado.")
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(f"Falha ao iniciar o laboratório. {error}")
