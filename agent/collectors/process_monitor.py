"""Coletor de processos: novos processos com cadeia de pais e inventário do host."""

from __future__ import annotations

import psutil

from .common import (
    MAX_ANCESTORS,
    Collector,
    Context,
    make_event,
    process_indicators,
    risk_of,
    strong,
)

ATTRS = [
    "pid",
    "ppid",
    "name",
    "username",
    "create_time",
    "exe",
    "cmdline",
    "memory_info",
    "cpu_percent",
]
SNAPSHOT_LIMIT = 500


def ancestry(pid: int, parents: dict[int, int], names: dict[int, str]) -> list[str]:
    """Names from the direct parent up to the root, bounded and cycle-safe."""
    chain: list[str] = []
    seen = {pid}
    current = parents.get(pid, 0)
    while current and current not in seen and len(chain) < MAX_ANCESTORS:
        seen.add(current)
        name = names.get(current, "")
        if name:
            chain.append(name)
        current = parents.get(current, 0)
    return chain


class ProcessMonitor(Collector):
    name = "processos"
    interval = 3.0

    def __init__(self, ctx: Context):
        super().__init__(ctx)
        self._known: set[tuple[int, float]] = set()
        self._primed = False

    def tick(self) -> None:
        raw = []
        for proc in psutil.process_iter(ATTRS, ad_value=None):
            info = proc.info
            if info.get("pid") is not None:
                raw.append(info)
        names = {info["pid"]: info.get("name") or "" for info in raw}
        parents = {info["pid"]: info.get("ppid") or 0 for info in raw}

        records = []
        for info in raw:
            pid = info["pid"]
            name = info.get("name") or ""
            exe = info.get("exe") or ""
            cmdline = " ".join(info.get("cmdline") or [])
            ppid = parents[pid]
            parent = names.get(ppid, "")
            memory = info.get("memory_info")
            records.append(
                {
                    "pid": pid,
                    "ppid": ppid,
                    "name": name,
                    "exe": exe,
                    "cmdline": cmdline,
                    "parent": parent,
                    "user": info.get("username") or "",
                    "create_time": float(info.get("create_time") or 0.0),
                    "cpu": float(info.get("cpu_percent") or 0.0),
                    "rss_mb": (memory.rss if memory else 0) / (1 << 20),
                    "tags": process_indicators(name, parent, exe, cmdline),
                }
            )

        self._publish_inventory(records)

        current = {(rec["pid"], rec["create_time"]) for rec in records}
        if self._primed:
            for rec in records:
                if (rec["pid"], rec["create_time"]) not in self._known:
                    self._report(rec, names, parents)
        # Processes that existed before the agent started are a baseline, not events.
        self._known = current
        self._primed = True

    def _publish_inventory(self, records: list[dict]) -> None:
        rows = [
            {
                "pid": rec["pid"],
                "ppid": rec["ppid"],
                "name": rec["name"][:128],
                "user": rec["user"][:128],
                "cpu_percent": round(min(rec["cpu"], 100_000.0), 1),
                "memory_mb": round(rec["rss_mb"], 1),
                "create_time": rec["create_time"],
                "exe": rec["exe"][:512],
                "cmdline": rec["cmdline"][:512],
                "risk": risk_of(rec["tags"]),
                "indicators": rec["tags"],
            }
            for rec in records
        ]
        rows.sort(key=lambda row: (-row["risk"], -row["cpu_percent"]))
        self.ctx.inventory.set_processes(rows[:SNAPSHOT_LIMIT], len(rows))

    def _report(
        self, rec: dict, names: dict[int, str], parents: dict[int, int]
    ) -> None:
        tags = rec["tags"]
        candidate = bool(strong(tags))
        digest = self.ctx.hashes.digest(rec["exe"]) if candidate else ""
        parent = rec["parent"] or "desconhecido"
        item = make_event(
            "process_create",
            f"{rec['name'] or 'processo'} (PID {rec['pid']}) iniciado por {parent}",
            tags,
            priority="candidate" if candidate else "routine",
            pid=rec["pid"],
            ppid=rec["ppid"],
            process=rec["name"],
            parent_name=rec["parent"],
            image_path=rec["exe"],
            sha256=digest,
            command_line=rec["cmdline"],
            user=rec["user"],
            ancestors=ancestry(rec["pid"], parents, names),
        )
        if candidate:
            self.ctx.emit(item)
        else:
            self.ctx.emit_routine("processos", item, per_minute=30)
