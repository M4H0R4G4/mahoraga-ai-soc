"""Coletor de persistência: chaves Run, pastas de inicialização, tarefas agendadas,
cron, systemd, autostart e perfis de shell.

A primeira leitura de cada fonte é a linha de base e não gera eventos. Depois disso,
inclusões e alterações viram eventos candidatos; remoções são rotineiras.
"""

from __future__ import annotations

import csv
import io
import locale
import os
import subprocess
import sys
import time
from pathlib import Path

from .common import (
    Collector,
    Context,
    basename,
    exe_of,
    is_temp,
    is_user_writable,
    make_event,
)

IS_WINDOWS = sys.platform == "win32"
TASK_INTERVAL = 300.0
PREVIEW_BYTES = 512
RUN_SUBKEYS = (
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
)
# Posições fixas das colunas de "schtasks /query /fo CSV /v" (a ordem não muda por idioma).
TASK_NAME, TASK_AUTHOR, TASK_TO_RUN = 1, 7, 8
VERBS = {"added": "adicionado", "changed": "alterado", "removed": "removido"}


class SnapshotDiff:
    """Compares snapshots. The first one is the baseline and yields no changes."""

    def __init__(self):
        self._previous: dict[str, str] | None = None

    def changes(self, current: dict[str, str]) -> list[tuple[str, str, str]]:
        previous, self._previous = self._previous, current
        if previous is None:
            return []
        changes = [
            ("added", key, value)
            for key, value in current.items()
            if key not in previous
        ]
        changes += [
            ("changed", key, value)
            for key, value in current.items()
            if key in previous and previous[key] != value
        ]
        changes += [
            ("removed", key, value)
            for key, value in previous.items()
            if key not in current
        ]
        return changes


def file_snapshot(paths: list[Path]) -> dict[str, str]:
    """Files named directly, or the files inside the directories named. Value = size:mtime."""
    found: dict[str, str] = {}
    for path in paths:
        try:
            if path.is_dir():
                entries = [child for child in path.iterdir() if child.is_file()]
            elif path.is_file():
                entries = [path]
            else:
                continue
        except OSError:
            continue
        for entry in entries:
            try:
                stat = entry.stat()
            except OSError:
                continue
            found[str(entry)] = f"{stat.st_size}:{stat.st_mtime_ns}"
    return found


def registry_snapshot() -> dict[str, str]:
    import winreg  # Windows only; imported lazily so the module loads elsewhere.

    found: dict[str, str] = {}
    for hive_name, hive in (
        ("HKCU", winreg.HKEY_CURRENT_USER),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE),
    ):
        for subkey in RUN_SUBKEYS:
            try:
                with winreg.OpenKey(hive, subkey) as handle:
                    index = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(handle, index)
                        except OSError:
                            break
                        found[f"{hive_name}\\{subkey}\\{name}"] = str(value)
                        index += 1
            except OSError:
                continue
    return found


def startup_folders() -> list[Path]:
    folders = []
    for variable in ("APPDATA", "PROGRAMDATA"):
        base = os.environ.get(variable)
        if base:
            folders.append(
                Path(base)
                / "Microsoft"
                / "Windows"
                / "Start Menu"
                / "Programs"
                / "Startup"
            )
    return folders


def linux_targets() -> list[Path]:
    home = Path.home()
    return [
        Path("/etc/crontab"),
        Path("/etc/cron.d"),
        Path("/var/spool/cron/crontabs"),
        Path("/var/spool/cron"),
        Path("/etc/systemd/system"),
        Path("/etc/rc.local"),
        Path("/etc/profile"),
        Path("/etc/bash.bashrc"),
        home / ".config" / "systemd" / "user",
        home / ".config" / "autostart",
        home / ".bashrc",
        home / ".profile",
        home / ".bash_profile",
        home / ".zshrc",
    ]


def tasks_snapshot() -> dict[str, str]:
    """Scheduled tasks as name -> 'author|command'. Output is decoded with the console code page."""
    done = subprocess.run(  # noqa: S603, S607 - fixed binary and arguments
        ["schtasks", "/query", "/fo", "CSV", "/v"],
        capture_output=True,
        text=True,
        encoding=locale.getpreferredencoding(False) or "utf-8",
        errors="replace",
        timeout=120,
        check=False,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if done.returncode != 0:
        raise RuntimeError(f"schtasks retornou {done.returncode}")
    found: dict[str, str] = {}
    for row in csv.reader(io.StringIO(done.stdout)):
        if len(row) > TASK_TO_RUN:
            found[row[TASK_NAME]] = f"{row[TASK_AUTHOR]}|{row[TASK_TO_RUN]}"
    return found


def preview(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(PREVIEW_BYTES)
    except OSError:
        return ""
    return " ".join(raw.decode("utf-8", "replace").split())[:300]


class PersistenceMonitor(Collector):
    name = "persistencia"
    interval = 30.0

    def __init__(self, ctx: Context):
        super().__init__(ctx)
        self._diffs: dict[str, SnapshotDiff] = {}
        self._last_tasks: float | None = None

    def _diff(self, source: str) -> SnapshotDiff:
        return self._diffs.setdefault(source, SnapshotDiff())

    def tick(self) -> None:
        if IS_WINDOWS:
            self._scan_windows()
        else:
            self._scan_linux()

    def _scan_windows(self) -> None:
        for kind, key, value in self._diff("registro").changes(registry_snapshot()):
            self._report(
                kind,
                "Chave de inicialização",
                key,
                value,
                target=exe_of(value),
                command=value,
            )
        for kind, key, value in self._diff("pastas").changes(
            file_snapshot(startup_folders())
        ):
            self._report(kind, "Pasta de inicialização", key, value, target=key)
        now = time.monotonic()
        if self._last_tasks is None or now - self._last_tasks >= TASK_INTERVAL:
            self._last_tasks = now
            for kind, key, value in self._diff("tarefas").changes(tasks_snapshot()):
                command = value.split("|", 1)[-1]
                self._report(
                    kind,
                    "Tarefa agendada",
                    key,
                    value,
                    target=exe_of(command),
                    command=command,
                    event_type="scheduled_task_change",
                    indicator="scheduled_task_change",
                )

    def _scan_linux(self) -> None:
        for kind, key, value in self._diff("arquivos").changes(
            file_snapshot(linux_targets())
        ):
            command = "" if kind == "removed" else preview(key)
            self._report(
                kind,
                "Arquivo de inicialização",
                key,
                value,
                target=key,
                command=command,
            )

    def _report(
        self,
        kind: str,
        label: str,
        key: str,
        value: str,
        target: str,
        command: str = "",
        event_type: str = "persistence_change",
        indicator: str = "persistence_change",
    ) -> None:
        removed = kind == "removed"
        tags: list[str] = [] if removed else [indicator]
        if not removed and is_temp(target):
            tags.append("temp_execution")
        elif not removed and is_user_writable(target):
            tags.append("user_writable_path")
        item = make_event(
            event_type,
            f"{label} {VERBS[kind]}: {key}",
            tags,
            priority="routine" if removed else "candidate",
            process=basename(key),
            image_path=target,
            command_line=command,
            action=kind,
        )
        if removed:
            self.ctx.emit_routine("persistencia", item, per_minute=30)
        else:
            self.ctx.emit(item)
