"""Base comum dos coletores do agente.

Contém o contrato de evento enviado a POST /api/v1/ingest/live, o buffer entre os
coletores e o envio, o cache de hashes, a limitação de taxa e as heurísticas locais.

As heurísticas só marcam indicadores. A classificação MITRE e o veredito ficam no
motor de IA, depois da ingestão. Evento rotineiro não entra no histórico: alimenta
apenas a telemetria ao vivo.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import re
import threading
import time
from collections import Counter, deque
from datetime import UTC, datetime
from ipaddress import ip_address

import psutil

log = logging.getLogger("mahoraga.agent")

# Limites espelhados de backend/app/live.py e backend/app/schemas.py. O backend rejeita
# o lote inteiro quando um campo excede o limite, então o agente corta antes de enviar.
LIMITS = {
    "event_type": 64,
    "priority": 16,
    "message": 4096,
    "host": 128,
    "user": 128,
    "action": 128,
    "process": 128,
    "parent_name": 128,
    "image_path": 4096,
    "sha256": 64,
    "command_line": 4096,
    "script_block": 4096,
    "src_ip": 45,
    "dst_ip": 45,
}
ANCESTOR_LIMIT = 128
MAX_ANCESTORS = 8
MAX_INDICATORS = 24
MAX_HASH_BYTES = 64 * 1024 * 1024
# Mesmo conjunto aceito por backend/app/live.py (INDICATORS).
INDICATOR_NAMES = frozenset(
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
C2_PORTS = frozenset({4444, 1337, 5555, 8443, 9001})
SHELLS = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "bash",
        "sh",
        "dash",
        "zsh",
    }
)
# Programas que abrem documentos, páginas ou servem requisições. Não deveriam abrir shell.
APPLICATIONS = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "acrord32.exe",
        "acrobat.exe",
        "msedge.exe",
        "chrome.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "iexplore.exe",
        "w3wp.exe",
        "httpd",
        "apache2",
        "nginx",
        "soffice.bin",
        "evince",
        "okular",
        "firefox-esr",
        "chromium",
        "chromium-browser",
    }
)
# Processos que normalmente não abrem conexões externas.
UNEXPECTED_NETWORK = SHELLS | {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "notepad.exe",
    "calc.exe",
    "mspaint.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
}
# Indicadores que sozinhos não tornam um evento candidato (pasta de usuário é comum).
WEAK = frozenset({"user_writable_path"})
TEMP_MARKERS = ("\\temp\\", "\\tmp\\", "\\dev\\shm\\", "\\var\\tmp\\")
USER_MARKERS = (
    "\\appdata\\roaming\\",
    "\\appdata\\local\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\home\\",
)
ENCODED = re.compile(
    r"\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/]{16,}={0,2}(?=\s|$)"
    r"|frombase64string|\b(?:iex|invoke-expression)\b"
    r"|\bbase64\s+(?:-d|--decode)\b",
    re.IGNORECASE,
)
DOWNLOAD = re.compile(
    r"\b(?:curl|wget)\b[^|]*\|\s*(?:ba|z|da)?sh\b|\bdownloadstring\b|"
    r"\bdownloadfile\b|\binvoke-webrequest\b|\bcertutil\b.*-urlcache",
    re.IGNORECASE,
)
SUSPICIOUS_SCRIPT = re.compile(
    r"mimikatz|reflection\.assembly|virtualalloc|set-mppreference\s+-disable"
    r"|amsiutils|-windowstyle\s+hidden|system\.net\.webclient",
    re.IGNORECASE,
)
RANSOM_EXTENSIONS = frozenset(
    {
        ".locked",
        ".encrypted",
        ".crypt",
        ".crypted",
        ".cry",
        ".lockbit",
        ".akira",
        ".basta",
        ".conti",
        ".royal",
        ".ryk",
        ".wncry",
        ".wnry",
        ".locky",
        ".zepto",
        ".ransom",
        ".blackcat",
    }
)
# Peso de cada indicador no risco local (0 a 100). Calibrado para triagem, não veredito.
WEIGHTS = {
    "encoded_command": 40,
    "download_cradle": 40,
    "suspicious_parent": 35,
    "temp_execution": 30,
    "user_writable_path": 10,
    "unexpected_network": 25,
    "c2_port": 25,
    "beaconing": 30,
    "connection_spike": 15,
    "suspicious_script": 35,
    "remote_thread": 40,
    "persistence_change": 30,
    "service_install": 30,
    "scheduled_task_change": 20,
    "account_change": 20,
    "failed_logon": 10,
    "special_privileges": 15,
    "sudo_shell": 25,
    "remote_service": 25,
    "mass_file_change": 30,
    "high_entropy": 25,
    "ransom_extension": 40,
    "large_outbound": 20,
}


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def clip(value: object, limit: int) -> str:
    return str(value)[:limit]


def risk_of(indicators) -> int:
    return min(100, sum(WEIGHTS.get(tag, 10) for tag in set(indicators)))


def norm_path(path: str) -> str:
    return (path or "").lower().replace("/", "\\")


def is_temp(path: str) -> bool:
    normalized = norm_path(path)
    return any(marker in normalized for marker in TEMP_MARKERS)


def is_user_writable(path: str) -> bool:
    normalized = norm_path(path)
    return any(marker in normalized for marker in USER_MARKERS)


def is_external(address: str) -> bool:
    try:
        addr = ip_address(address.split("%")[0])
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    )


def script_indicators(text: str) -> list[str]:
    """Indicators found in PowerShell script blocks or command lines."""
    tags = []
    if ENCODED.search(text):
        tags.append("encoded_command")
    if DOWNLOAD.search(text):
        tags.append("download_cradle")
    if SUSPICIOUS_SCRIPT.search(text):
        tags.append("suspicious_script")
    return tags


def process_indicators(name: str, parent: str, exe: str, cmdline: str) -> list[str]:
    tags = []
    if name.lower() in SHELLS and parent.lower() in APPLICATIONS:
        tags.append("suspicious_parent")
    if is_temp(exe):
        tags.append("temp_execution")
    elif is_user_writable(exe):
        tags.append("user_writable_path")
    if cmdline:
        tags.extend(script_indicators(cmdline))
    return sorted(set(tags))


def strong(tags) -> list[str]:
    return [tag for tag in tags if tag not in WEAK]


def basename(path: str) -> str:
    return re.split(r"[\\/]", (path or "").strip())[-1]


def exe_of(command: str) -> str:
    """Executable named by a command line such as '"C:\\x y\\a.exe" /s' or '/usr/bin/tool -d'."""
    text = (command or "").strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        return text[1:end] if end > 0 else text[1:]
    return text.split(" ")[0] if text else ""


def make_event(
    event_type: str, message: str, indicators=(), priority=None, **fields
) -> dict:
    """Evento no contrato de /api/v1/ingest/live. Campos vazios são omitidos."""
    tags = sorted({tag for tag in indicators if tag in INDICATOR_NAMES})[
        :MAX_INDICATORS
    ]
    item = {
        "timestamp": utc_now(),
        "event_type": clip(event_type, LIMITS["event_type"]),
        "priority": priority or ("candidate" if tags else "routine"),
        "message": clip(message, LIMITS["message"]),
        "indicators": tags,
        "count": 1,
    }
    for key, value in fields.items():
        if value is None or value == "":
            continue
        item[key] = clip(value, LIMITS[key]) if key in LIMITS else value
    if "ancestors" in item:
        item["ancestors"] = [
            clip(name, ANCESTOR_LIMIT)
            for name in item["ancestors"][:MAX_ANCESTORS]
            if name
        ]
    return item


def entropy(sample: bytes) -> float:
    """Shannon entropy in bits per byte. Encrypted data approaches 8."""
    if not sample:
        return 0.0
    total = len(sample)
    return -sum(
        (count / total) * math.log2(count / total) for count in Counter(sample).values()
    )


def describe_pid(pid: int) -> tuple[str, str]:
    """(name, executable) of a live process, or empty strings when unavailable."""
    if pid <= 0:
        return "", ""
    try:
        proc = psutil.Process(pid)
        name = proc.name()
    except (psutil.Error, OSError, ValueError):
        return "", ""
    try:
        exe = proc.exe()
    except (psutil.Error, OSError, ValueError):
        exe = ""
    return name, exe


class HashCache:
    """SHA-256 of executables, cached by path, size and mtime. Large files are skipped."""

    def __init__(self, limit: int = 4096):
        self._items: dict[tuple, str] = {}
        self._limit = limit

    def digest(self, path: str) -> str:
        if not path:
            return ""
        try:
            stat = os.stat(path)
        except OSError:
            return ""
        if not os.path.isfile(path) or stat.st_size > MAX_HASH_BYTES:
            return ""
        key = (path, stat.st_size, stat.st_mtime_ns)
        if key not in self._items:
            if len(self._items) >= self._limit:
                self._items.clear()
            digest = hashlib.sha256()
            try:
                with open(path, "rb") as handle:
                    for chunk in iter(lambda: handle.read(1 << 20), b""):
                        digest.update(chunk)
            except OSError:
                return ""
            self._items[key] = digest.hexdigest()
        return self._items[key]


class Buffer:
    """Bounded FIFO between collectors and the sender. The oldest items drop first."""

    def __init__(self, limit: int = 5000):
        self._items: deque = deque(maxlen=limit)
        self._lock = threading.Lock()
        self.dropped = 0

    def put(self, item: dict) -> None:
        with self._lock:
            if len(self._items) == self._items.maxlen:
                self.dropped += 1
            self._items.append(item)

    def take(self, limit: int = 200) -> list[dict]:
        with self._lock:
            return [self._items.popleft() for _ in range(min(limit, len(self._items)))]

    def requeue(self, items: list[dict]) -> None:
        with self._lock:
            for item in reversed(items):
                self._items.appendleft(item)

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


class RateLimiter:
    def __init__(self):
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, per_minute: int) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and now - hits[0] > 60:
                hits.popleft()
            if len(hits) >= per_minute:
                return False
            hits.append(now)
            return True


class Inventory:
    """Latest host snapshot. Collectors write it; the heartbeat reads it."""

    def __init__(self):
        self._lock = threading.Lock()
        self._processes: list[dict] = []
        self._sockets: list[dict] = []
        self._process_total = 0
        self._socket_total = 0
        self._status: dict[str, str] = {}

    def set_processes(self, rows: list[dict], total: int) -> None:
        with self._lock:
            self._processes, self._process_total = rows, total

    def set_sockets(self, rows: list[dict], total: int) -> None:
        with self._lock:
            self._sockets, self._socket_total = rows, total

    def set_status(self, name: str, text: str) -> None:
        with self._lock:
            self._status[name] = text[:120]

    def snapshot(self) -> tuple[list[dict], list[dict], int, int, dict[str, str]]:
        with self._lock:
            return (
                list(self._processes),
                list(self._sockets),
                self._process_total,
                self._socket_total,
                dict(list(self._status.items())[:16]),
            )


class Context:
    """Shared services handed to every collector."""

    def __init__(self, settings, buffer: Buffer, inventory: Inventory):
        self.settings = settings
        self.buffer = buffer
        self.inventory = inventory
        self.limiter = RateLimiter()
        self.hashes = HashCache()
        self._names: dict[int, tuple[float, tuple[str, str]]] = {}
        self._lock = threading.Lock()

    def emit(self, item: dict) -> None:
        """Candidates are rate limited globally so a storm cannot flood the uplink."""
        if item.get("priority") == "candidate" and not self.limiter.allow(
            "candidate", 600
        ):
            return
        self.buffer.put(item)

    def emit_routine(self, key: str, item: dict, per_minute: int = 60) -> None:
        if self.limiter.allow(key, per_minute):
            self.buffer.put(item)

    def status(self, name: str, text: str) -> None:
        self.inventory.set_status(name, text)

    def describe(self, pid: int) -> tuple[str, str]:
        """Cached name and executable for a pid. Entries expire after 30 seconds."""
        now = time.monotonic()
        with self._lock:
            cached = self._names.get(pid)
        if cached and now - cached[0] < 30:
            return cached[1]
        value = describe_pid(pid)
        with self._lock:
            if len(self._names) > 8192:
                self._names.clear()
            self._names[pid] = (now, value)
        return value


class Unavailable(RuntimeError):
    """The source exists but this host denies it, for example Security log without admin."""


class Collector:
    """Runs tick() on a fixed interval. A failing collector never stops the agent."""

    name = "coletor"
    interval = 5.0
    retry_after = 60.0

    def __init__(self, ctx: Context):
        self.ctx = ctx
        self._last_text = ""

    def tick(self) -> None:
        raise NotImplementedError

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            delay = self.interval
            try:
                self.tick()
                text = "ok"
            except Unavailable as error:
                text = f"indisponível: {error}"
                delay = self.retry_after
            except Exception as error:  # noqa: BLE001 - keep the agent alive on any collector bug
                text = f"erro: {type(error).__name__}: {error}"
                delay = self.retry_after
            self.ctx.status(self.name, text)
            if text != self._last_text:
                if text == "ok":
                    log.info("Coletor %s ativo.", self.name)
                else:
                    log.warning("Coletor %s: %s", self.name, text)
                self._last_text = text
            stop.wait(delay)
