"""Ação de resposta executada a pedido do analista.

Desligada por padrão: só age quando MAHORAGA_ALLOW_RESPONSE=1 no agente. Antes de
finalizar, confere se o PID ainda é o mesmo processo analisado (horário de criação
e nome), recusa processos protegidos e nunca finaliza o próprio agente.
"""

from __future__ import annotations

import os

import psutil
from config import Settings

PROTECTED = frozenset(
    {
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "smss.exe",
        "system",
        "system idle process",
        "memory compression",
        "registry",
        "init",
        "systemd",
        "launchd",
    }
)
CREATE_TIME_TOLERANCE = 0.01
WAIT_SECONDS = 5


def execute(settings: Settings, command: dict) -> tuple[str, str]:
    """Return (status, message) for the backend result endpoint."""
    if command.get("action") != "terminate_process":
        return "failed", "Ação não suportada pelo agente."
    if not settings.response_enabled:
        return "failed", "Respostas desativadas no agente (MAHORAGA_ALLOW_RESPONSE=0)."
    try:
        pid = int(command["pid"])
        created = float(command["create_time"])
    except (KeyError, TypeError, ValueError):
        return "failed", "Comando sem PID ou horário de criação válidos."
    expected = str(command.get("process") or "").strip().lower()
    return terminate(pid, created, expected, own_pid=os.getpid())


def terminate(pid: int, created: float, expected: str, own_pid: int) -> tuple[str, str]:
    if pid <= 0 or pid == own_pid:
        return "failed", "PID não pode ser finalizado pelo agente."
    try:
        proc = psutil.Process(pid)
        name = proc.name().lower()
        started = proc.create_time()
    except psutil.NoSuchProcess:
        return "failed", "Processo não encontrado; talvez já tenha encerrado."
    except psutil.Error as error:
        return "failed", f"Não foi possível acessar o processo: {type(error).__name__}."
    if name in PROTECTED:
        return "failed", f"{name} é protegido e não pode ser finalizado."
    if abs(started - created) > CREATE_TIME_TOLERANCE:
        return (
            "failed",
            "PID reutilizado: o horário de criação não confere com a análise.",
        )
    if expected and name != expected:
        return "failed", "O nome do processo não confere com a análise."
    try:
        proc.terminate()
        proc.wait(timeout=WAIT_SECONDS)
    except psutil.TimeoutExpired:
        return "failed", f"Processo continua ativo após {WAIT_SECONDS} s."
    except psutil.AccessDenied:
        return (
            "failed",
            "Permissão negada. Execute o agente como administrador se necessário.",
        )
    except psutil.NoSuchProcess:
        return "done", f"Processo {name} (PID {pid}) encerrou antes da confirmação."
    except psutil.Error as error:
        return "failed", f"Falha ao finalizar: {type(error).__name__}."
    return "done", f"Processo {name} (PID {pid}) finalizado."
