"""Coletor de logs do sistema operacional.

Windows: lê os canais Security, System, PowerShell/Operational e Sysmon/Operational
com wevtutil, em ordem de número de registro. Ao iniciar, o agente marca o registro
mais recente e não relê o histórico. Sem Sysmon ou sem permissão, o canal é reportado
como indisponível em vez de falhar.

Linux: segue o journald (journalctl -f) ou, sem ele, /var/log/auth.log.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections import deque

from .common import (
    C2_PORTS,
    RANSOM_EXTENSIONS,
    UNEXPECTED_NETWORK,
    Collector,
    Context,
    Unavailable,
    basename,
    exe_of,
    is_external,
    is_temp,
    is_user_writable,
    make_event,
    process_indicators,
    script_indicators,
    strong,
)

IS_WINDOWS = sys.platform == "win32"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
WIN_CHANNELS = (
    ("Security", "EventID=4625 or EventID=4672 or EventID=4697"),
    ("System", "EventID=7045"),
    ("Microsoft-Windows-PowerShell/Operational", "EventID=4104"),
    (
        "Microsoft-Windows-Sysmon/Operational",
        "EventID=1 or EventID=3 or EventID=8 or EventID=11 or EventID=13",
    ),
)
BATCH = 200
ACCESS_DENIED = 5
CHANNEL_NOT_FOUND = 15007
RETRY_CHANNEL = 60.0
FAILURE_WINDOW = 20.0
FAILURE_CANDIDATE = 3
PERSISTENCE_KEY = re.compile(
    r"currentversion\\(?:run|runonce)|winlogon\\(?:shell|userinit)", re.IGNORECASE
)
SERVICE_ACCOUNTS = frozenset({"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", ""})
AUTH_LOGS = ("/var/log/auth.log", "/var/log/secure")
FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port"
)
INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port"
)
SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s+:\s.*?COMMAND=(?P<command>.+)$")
SHELL_BINARY = re.compile(r"(?:^|/)(?:ba|z|da|k)?sh$")


def _to_int(value: object, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _address(value: str) -> str:
    """Source address when it is a real IP. '-' and empty values mean no address."""
    text = (value or "").strip().split("%")[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


class FailureWindow:
    """Counts failed logons per (user, source) and flushes after a window or quiet period."""

    def __init__(self, window: float = FAILURE_WINDOW):
        self._window = window
        self._items: dict[tuple[str, str], list] = {}

    def add(self, user: str, source: str, now: float) -> None:
        item = self._items.get((user, source))
        if item is None:
            self._items[(user, source)] = [1, now, now]
        else:
            item[0] += 1
            item[2] = now

    def flush(self, now: float) -> list[tuple[str, str, int]]:
        done = []
        for key, (count, first, last) in list(self._items.items()):
            if now - first >= self._window or now - last >= self._window:
                done.append((key[0], key[1], count))
                del self._items[key]
        return done


def run_wevtutil(args: list[str]) -> str:
    kwargs: dict = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": 30,
        "check": False,
    }
    if IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    done = subprocess.run(["wevtutil", *args], **kwargs)  # noqa: S603, S607 - fixed binary
    # Exit codes are Win32 error numbers, so they do not depend on the Windows language.
    if done.returncode == ACCESS_DENIED:
        raise Unavailable("sem permissão; execute o agente como administrador")
    if done.returncode == CHANNEL_NOT_FOUND:
        raise Unavailable("canal ausente neste host")
    if done.returncode != 0:
        raise RuntimeError(f"wevtutil retornou {done.returncode}")
    return done.stdout


def parse_events(text: str) -> list[dict]:
    """Parse wevtutil /f:xml output (a sequence of Event elements without a root)."""
    body = re.sub(r"<\?xml[^>]*\?>", "", text or "").strip()
    if not body:
        return []
    root = ET.fromstring(f"<Events>{body}</Events>")  # noqa: S314 - local wevtutil output
    records = []
    for node in root.iter(NS + "Event"):
        system = node.find(NS + "System")
        if system is None:
            continue
        data: dict[str, str] = {}
        block = node.find(NS + "EventData")
        if block is not None:
            for index, item in enumerate(block):
                data[item.get("Name") or f"Data{index}"] = (item.text or "").strip()
        time_node = system.find(NS + "TimeCreated")
        records.append(
            {
                "record_id": _to_int(system.findtext(NS + "EventRecordID")),
                "event_id": _to_int(system.findtext(NS + "EventID")),
                "channel": system.findtext(NS + "Channel") or "",
                "computer": system.findtext(NS + "Computer") or "",
                "time": time_node.get("SystemTime", "")
                if time_node is not None
                else "",
                "data": data,
            }
        )
    return records


def parse_auth_line(message: str) -> dict | None:
    """Normalize sshd and sudo lines. Other lines are ignored."""
    match = FAILED.search(message) or INVALID.search(message)
    if match:
        return {"kind": "failure", "user": match["user"], "ip": _address(match["ip"])}
    match = ACCEPTED.search(message)
    if match:
        return {"kind": "success", "user": match["user"], "ip": _address(match["ip"])}
    match = SUDO.search(message)
    if match:
        return {
            "kind": "sudo",
            "user": match["user"],
            "command": match["command"].strip(),
        }
    return None


def hash_from(hashes: str) -> str:
    match = re.search(r"SHA256=([0-9A-Fa-f]{64})", hashes or "")
    return match.group(1).lower() if match else ""


class JournalReader:
    """Streams journalctl in a background thread. The collector drains the lines."""

    def __init__(self):
        self.lines: deque[str] = deque(maxlen=20000)
        self._proc = subprocess.Popen(  # noqa: S603, S607 - fixed binary and arguments
            [
                "journalctl",
                "-f",
                "-o",
                "json",
                "-n",
                "0",
                "--no-pager",
                "_COMM=sshd",
                "_COMM=sudo",
                "_COMM=su",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        threading.Thread(target=self._read, name="journalctl", daemon=True).start()

    def _read(self) -> None:
        for line in self._proc.stdout:
            self.lines.append(line)

    @property
    def alive(self) -> bool:
        return self._proc.poll() is None

    def close(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()


class AuthTail:
    """Follows an auth log file from its end, consuming only complete lines."""

    def __init__(self):
        self.path = next((p for p in AUTH_LOGS if os.path.isfile(p)), "")
        self._offset: int | None = None

    def read_new(self) -> list[str]:
        if not self.path:
            raise Unavailable("nenhum log de autenticação encontrado")
        size = os.path.getsize(self.path)
        if self._offset is None:
            self._offset = size
            return []
        if size < self._offset:
            self._offset = 0
        with open(self.path, "rb") as handle:
            handle.seek(self._offset)
            data = handle.read(1 << 20)
        cut = data.rfind(b"\n")
        if cut < 0:
            return []
        self._offset += cut + 1
        return data[: cut + 1].decode("utf-8", "replace").splitlines()


class OSLogsMonitor(Collector):
    name = "logs"
    interval = 5.0

    def __init__(self, ctx: Context):
        super().__init__(ctx)
        self._failures = FailureWindow()
        self._bookmarks: dict[str, int] = {}
        self._retry_at: dict[str, float] = {}
        self._journal: JournalReader | None = None
        self._tail: AuthTail | None = None

    def tick(self) -> None:
        if IS_WINDOWS:
            self._tick_windows()
        else:
            self._tick_linux()
        for user, source, count in self._failures.flush(time.monotonic()):
            tags = ["failed_logon"] if count >= FAILURE_CANDIDATE else []
            self._route(
                make_event(
                    "logon_failure",
                    f"{count} falha(s) de autenticação para {user or 'conta desconhecida'}"
                    f" a partir de {source or 'origem local'}",
                    tags,
                    user=user,
                    src_ip=source,
                    count=count,
                    action="logon_failed",
                )
            )

    def _route(self, item: dict) -> None:
        if item["priority"] == "candidate":
            self.ctx.emit(item)
        else:
            self.ctx.emit_routine(item["event_type"], item, per_minute=60)

    # Windows

    def _tick_windows(self) -> None:
        now = time.monotonic()
        for channel, selector in WIN_CHANNELS:
            key = f"log:{channel}"
            if now < self._retry_at.get(channel, 0.0):
                continue
            try:
                self._poll(channel, selector)
                self.ctx.status(key, "ok")
            except Unavailable as error:
                self._retry_at[channel] = now + RETRY_CHANNEL
                self.ctx.status(key, f"indisponível: {error}")
            except (OSError, RuntimeError, ET.ParseError) as error:
                self._retry_at[channel] = now + RETRY_CHANNEL
                self.ctx.status(key, f"erro: {error}")

    def _poll(self, channel: str, selector: str) -> None:
        last = self._bookmarks.get(channel)
        if last is None:
            newest = parse_events(
                run_wevtutil(["qe", channel, "/c:1", "/rd:true", "/f:xml"])
            )
            self._bookmarks[channel] = max((r["record_id"] for r in newest), default=0)
            return
        query = f"*[System[({selector}) and EventRecordID>{last}]]"
        records = parse_events(
            run_wevtutil(["qe", channel, f"/q:{query}", f"/c:{BATCH}", "/f:xml"])
        )
        for record in sorted(records, key=lambda r: r["record_id"]):
            self._bookmarks[channel] = max(
                self._bookmarks[channel], record["record_id"]
            )
            item = self._from_windows(record)
            if item is not None:
                self._route(item)

    def _from_windows(self, record: dict) -> dict | None:
        event_id = record["event_id"]
        data = record["data"]
        channel = record["channel"]
        if channel == "Security" and event_id == 4625:
            self._failures.add(
                data.get("TargetUserName", ""),
                _address(data.get("IpAddress", "")),
                time.monotonic(),
            )
            return None
        if channel == "Security" and event_id == 4672:
            user = data.get("SubjectUserName", "")
            special = user.upper() not in SERVICE_ACCOUNTS and not user.endswith("$")
            tags = ["special_privileges"] if special else []
            return make_event(
                "privilege_assignment",
                f"Privilégios especiais atribuídos a {user or 'conta desconhecida'}",
                tags,
                user=user,
                action="special_privileges",
            )
        if event_id in (4697, 7045):
            name = data.get("ServiceName", "")
            path = data.get("ServiceFileName") or data.get("ImagePath", "")
            user = data.get("SubjectUserName") or data.get("AccountName", "")
            exe = exe_of(path)
            tags = ["service_install"]
            if is_temp(exe):
                tags.append("temp_execution")
            elif is_user_writable(exe):
                tags.append("user_writable_path")
            return make_event(
                "service_install",
                f"Serviço instalado: {name} ({path})",
                tags,
                priority="candidate",
                user=user,
                process=name,
                image_path=exe,
                command_line=path,
                action="service_install",
            )
        if channel.startswith("Microsoft-Windows-PowerShell") and event_id == 4104:
            text = data.get("ScriptBlockText", "")
            if not text:
                return None
            return make_event(
                "script_block",
                f"Bloco PowerShell: {text[:200]}",
                script_indicators(text),
                script_block=text,
                action="script_block",
            )
        if channel.startswith("Microsoft-Windows-Sysmon"):
            return self._from_sysmon(event_id, data)
        return None

    def _from_sysmon(self, event_id: int, data: dict) -> dict | None:
        if event_id == 1:
            image = data.get("Image", "")
            cmdline = data.get("CommandLine", "")
            parent_image = data.get("ParentImage", "")
            name = basename(image)
            parent = basename(parent_image)
            tags = process_indicators(name, parent, image, cmdline)
            return make_event(
                "sysmon_process",
                f"{name} (PID {data.get('ProcessId', '?')}) iniciado por {parent or 'desconhecido'}",
                tags,
                priority="candidate" if strong(tags) else "routine",
                pid=_to_int(data.get("ProcessId")),
                ppid=_to_int(data.get("ParentProcessId")),
                process=name,
                parent_name=parent,
                image_path=image,
                sha256=hash_from(data.get("Hashes", "")),
                command_line=cmdline,
                user=data.get("User", ""),
            )
        if event_id == 3:
            image = data.get("Image", "")
            name = basename(image)
            destination = _address(data.get("DestinationIp", ""))
            port = _to_int(data.get("DestinationPort"))
            tags = []
            if port in C2_PORTS:
                tags.append("c2_port")
            if (
                destination
                and is_external(destination)
                and name.lower() in UNEXPECTED_NETWORK
            ):
                tags.append("unexpected_network")
            if is_temp(image):
                tags.append("temp_execution")
            return make_event(
                "sysmon_network",
                f"{name} conectou a {destination or '?'}:{port}",
                tags,
                priority="candidate" if strong(tags) else "routine",
                pid=_to_int(data.get("ProcessId")),
                process=name,
                image_path=image,
                src_ip=_address(data.get("SourceIp", "")),
                dst_ip=destination,
                port=port,
            )
        if event_id == 8:
            source = basename(data.get("SourceImage", ""))
            target = basename(data.get("TargetImage", ""))
            return make_event(
                "sysmon_remote_thread",
                f"{source} criou thread remota em {target}",
                ["remote_thread"],
                pid=_to_int(data.get("SourceProcessId")),
                process=source,
                image_path=data.get("SourceImage", ""),
                action="create_remote_thread",
            )
        if event_id == 11:
            target = data.get("TargetFilename", "")
            if os.path.splitext(target)[1].lower() not in RANSOM_EXTENSIONS:
                return None
            return make_event(
                "sysmon_file",
                f"Arquivo com extensão de ransomware: {target}",
                ["ransom_extension"],
                priority="candidate",
                pid=_to_int(data.get("ProcessId")),
                process=basename(data.get("Image", "")),
                image_path=data.get("Image", ""),
                action="file_create",
            )
        if event_id == 13:
            target = data.get("TargetObject", "")
            if not PERSISTENCE_KEY.search(target):
                return None
            return make_event(
                "sysmon_registry",
                f"Valor de inicialização alterado: {target}",
                ["persistence_change"],
                priority="candidate",
                pid=_to_int(data.get("ProcessId")),
                process=basename(data.get("Image", "")),
                image_path=data.get("Image", ""),
                command_line=data.get("Details", ""),
                action="registry_set",
            )
        return None

    # Linux

    def _tick_linux(self) -> None:
        if self._journal is None and self._tail is None:
            if shutil.which("journalctl"):
                self._journal = JournalReader()
            else:
                self._tail = AuthTail()
        if self._journal is not None:
            if not self._journal.alive:
                self._journal = None
                raise Unavailable("journalctl encerrou; nova tentativa em instantes")
            while self._journal.lines:
                raw = self._journal.lines.popleft()
                try:
                    message = json.loads(raw).get("MESSAGE", "")
                except (ValueError, AttributeError):
                    continue
                if isinstance(message, str):
                    self._handle_auth(message)
            return
        for line in self._tail.read_new():
            self._handle_auth(line)

    def _handle_auth(self, message: str) -> None:
        parsed = parse_auth_line(message)
        if parsed is None:
            return
        if parsed["kind"] == "failure":
            self._failures.add(parsed["user"], parsed["ip"], time.monotonic())
        elif parsed["kind"] == "success":
            self._route(
                make_event(
                    "logon_success",
                    f"Login aceito para {parsed['user']} a partir de {parsed['ip'] or 'origem local'}",
                    user=parsed["user"],
                    src_ip=parsed["ip"],
                    action="logon_success",
                )
            )
        elif parsed["kind"] == "sudo":
            command = parsed["command"]
            first = command.split()[0] if command.split() else ""
            tags = ["sudo_shell"] if SHELL_BINARY.search(first) else []
            self._route(
                make_event(
                    "sudo_command",
                    f"{parsed['user']} executou via sudo: {command[:200]}",
                    tags,
                    user=parsed["user"],
                    command_line=command,
                    action="sudo",
                )
            )
