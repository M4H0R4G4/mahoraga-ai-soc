"""Coletor de arquivos: rajadas de alteração, entropia alta e extensões de ransomware.

Eventos do sistema de arquivos chegam pelo watchdog em outra thread. Eles são
enfileirados e analisados no ciclo do coletor, que mantém a thread do observador leve.
"""

from __future__ import annotations

import os
import time
from collections import deque

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .common import (
    RANSOM_EXTENSIONS,
    Collector,
    Context,
    Unavailable,
    entropy,
    make_event,
)

BURST_WINDOW = 10.0
BURST_THRESHOLD = 40
BURST_COOLDOWN = 120.0
ENTROPY_THRESHOLD = 7.5
SAMPLE_BYTES = 64 * 1024
MIN_SIZE = 4096
MAX_SIZE = 50 * 1024 * 1024
ALERT_COOLDOWN = 600.0
QUEUE_LIMIT = 20000
PER_TICK = 2000
# Só formatos de texto: arquivos já comprimidos (docx, pdf, zip, imagens) têm entropia alta por natureza.
TEXT_EXTENSIONS = frozenset(
    {
        ".txt",
        ".csv",
        ".md",
        ".json",
        ".xml",
        ".html",
        ".htm",
        ".sql",
        ".py",
        ".js",
        ".ts",
        ".ps1",
        ".bat",
        ".cmd",
        ".sh",
        ".log",
        ".ini",
        ".cfg",
        ".yml",
        ".yaml",
    }
)
IGNORED_PARTS = ("\\.git\\", "/.git/", "node_modules", "\\~$", "/~$")


def _ignored(path: str) -> bool:
    return any(part in path for part in IGNORED_PARTS)


class _Sink(FileSystemEventHandler):
    def __init__(self, queue: deque):
        super().__init__()
        self._queue = queue

    def on_created(self, event):
        self._note("created", event.src_path, event.is_directory)

    def on_modified(self, event):
        self._note("modified", event.src_path, event.is_directory)

    def on_moved(self, event):
        self._note(
            "moved",
            getattr(event, "dest_path", "") or event.src_path,
            event.is_directory,
        )

    def _note(self, kind: str, path: str, is_directory: bool) -> None:
        if not is_directory and path:
            self._queue.append((kind, os.fsdecode(path)))


class FileMonitor(Collector):
    name = "arquivos"
    interval = 1.0
    retry_after = 60.0

    def __init__(self, ctx: Context):
        super().__init__(ctx)
        self._queue: deque = deque(maxlen=QUEUE_LIMIT)
        self._observer: Observer | None = None
        self._changes: deque = deque()
        self._last_burst = -BURST_COOLDOWN
        self._alerts: dict[str, float] = {}

    def _start(self) -> None:
        directories = [d for d in self.ctx.settings.watch_dirs if os.path.isdir(d)]
        if not directories:
            raise Unavailable("nenhum diretório monitorado existe")
        observer = Observer()
        handler = _Sink(self._queue)
        for directory in directories:
            observer.schedule(handler, directory, recursive=True)
        observer.daemon = True
        observer.start()
        self._observer = observer

    def tick(self) -> None:
        if self._observer is None:
            self._start()
        if not self._observer.is_alive():
            self._observer = None
            raise Unavailable("observador de arquivos encerrou")
        now = time.monotonic()
        for _ in range(min(PER_TICK, len(self._queue))):
            kind, path = self._queue.popleft()
            if _ignored(path):
                continue
            self._changes.append((now, path))
            self._inspect(kind, path, now)
        while self._changes and now - self._changes[0][0] > BURST_WINDOW:
            self._changes.popleft()
        distinct = {path for _, path in self._changes}
        if (
            len(distinct) >= BURST_THRESHOLD
            and now - self._last_burst >= BURST_COOLDOWN
        ):
            self._last_burst = now
            self.ctx.emit(
                make_event(
                    "file_burst",
                    f"{len(distinct)} arquivos alterados em {int(BURST_WINDOW)} s",
                    ["mass_file_change"],
                    count=len(distinct),
                    action="mass_change",
                )
            )
            self._changes.clear()

    def _inspect(self, kind: str, path: str, now: float) -> None:
        extension = os.path.splitext(path)[1].lower()
        if extension in RANSOM_EXTENSIONS and self._due(path, now):
            self.ctx.emit(
                make_event(
                    "file_entropy",
                    f"Arquivo com extensão de ransomware: {path}",
                    ["ransom_extension"],
                    priority="candidate",
                    action=kind,
                )
            )
            return
        if (
            kind == "moved"
            or extension not in TEXT_EXTENSIONS
            or not self._due(path, now)
        ):
            return
        try:
            size = os.path.getsize(path)
            if not MIN_SIZE <= size <= MAX_SIZE:
                return
            with open(path, "rb") as handle:
                sample = handle.read(SAMPLE_BYTES)
        except OSError:
            return
        value = entropy(sample)
        if value >= ENTROPY_THRESHOLD:
            self.ctx.emit(
                make_event(
                    "file_entropy",
                    f"Conteúdo com entropia {value:.2f} bits/byte em {path}",
                    ["high_entropy"],
                    priority="candidate",
                    action=kind,
                )
            )

    def _due(self, path: str, now: float) -> bool:
        """At most one alert per file per cooldown, so a single file cannot flood the feed."""
        if now - self._alerts.get(path, -ALERT_COOLDOWN) < ALERT_COOLDOWN:
            return False
        self._alerts[path] = now
        if len(self._alerts) > 50000:
            self._alerts.clear()
        return True
