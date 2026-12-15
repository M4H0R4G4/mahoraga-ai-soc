"""Configuração do agente. Vem do ambiente; o token também pode vir do .env da raiz."""

from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

AGENT_DIR = Path(__file__).resolve().parent
REPO_ENV = AGENT_DIR.parent / ".env"
STATE_DIR = AGENT_DIR / ".state"
TRUTHY = frozenset({"1", "true", "yes", "on"})
LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
AGENT_ID = re.compile(r"[A-Za-z0-9_-]{8,64}")


class ConfigError(ValueError):
    """Invalid agent configuration. The message is shown to the operator."""


@dataclass(frozen=True)
class Settings:
    server_url: str
    token: str
    response_enabled: bool
    criticality: int
    heartbeat_interval: float
    flush_interval: float
    watch_dirs: tuple[str, ...]
    state_dir: Path
    log_level: str

    @property
    def loopback(self) -> bool:
        return urlsplit(self.server_url).hostname in LOOPBACK


def _token_from_env_file(path: Path) -> str:
    """Only the AGENT_TOKEN line is read. The rest of the file is never loaded."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    for line in lines:
        key, sep, value = line.partition("=")
        if sep and key.strip() == "AGENT_TOKEN":
            return value.strip().strip("\"'")
    return ""


def _default_watch_dirs() -> tuple[str, ...]:
    home = Path.home()
    return tuple(str(home / name) for name in ("Desktop", "Documents", "Downloads"))


def _number(environ, name: str, default, low, high, cast):
    raw = (environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = cast(raw)
    except ValueError:
        raise ConfigError(f"{name} deve ser numérico.") from None
    if not low <= value <= high:
        raise ConfigError(f"{name} deve estar entre {low} e {high}.")
    return value


def load_settings(
    environ=None, env_file: Path = REPO_ENV, state_dir: Path = STATE_DIR
) -> Settings:
    environ = os.environ if environ is None else environ
    url = (environ.get("MAHORAGA_URL") or "http://127.0.0.1:8080").strip().rstrip("/")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError("MAHORAGA_URL deve começar com http:// ou https://.")
    token = (environ.get("AGENT_TOKEN") or "").strip() or _token_from_env_file(env_file)
    if len(token.encode()) < 32:
        raise ConfigError(
            "AGENT_TOKEN ausente ou com menos de 32 bytes. Use o mesmo valor configurado no backend."
        )
    raw_dirs = (environ.get("MAHORAGA_WATCH_DIRS") or "").strip()
    watch = (
        tuple(part for part in raw_dirs.split(os.pathsep) if part.strip())
        if raw_dirs
        else _default_watch_dirs()
    )
    return Settings(
        server_url=url,
        token=token,
        response_enabled=(environ.get("MAHORAGA_ALLOW_RESPONSE") or "0").strip().lower()
        in TRUTHY,
        criticality=_number(environ, "MAHORAGA_CRITICALITY", 3, 1, 5, int),
        heartbeat_interval=_number(
            environ, "MAHORAGA_HEARTBEAT_SECONDS", 10.0, 2.0, 300.0, float
        ),
        flush_interval=_number(
            environ, "MAHORAGA_FLUSH_SECONDS", 2.0, 0.5, 60.0, float
        ),
        watch_dirs=watch,
        state_dir=Path(state_dir),
        log_level=(environ.get("MAHORAGA_LOG_LEVEL") or "INFO").strip().upper(),
    )


def load_or_create_agent_id(state_dir: Path) -> str:
    """Stable random id for this host, kept in the git-ignored state folder."""
    path = state_dir / "agent_id"
    try:
        value = path.read_text(encoding="utf-8").strip()
        if AGENT_ID.fullmatch(value):
            return value
    except OSError:
        pass
    value = secrets.token_urlsafe(16)
    state_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(value + "\n", encoding="utf-8")
    return value
