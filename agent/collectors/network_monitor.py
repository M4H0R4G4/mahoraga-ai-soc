"""Coletor de rede: conexões TCP estabelecidas, portas suspeitas, beaconing e picos."""

from __future__ import annotations

import statistics
import time
from collections import deque

import psutil

from .common import (
    C2_PORTS,
    UNEXPECTED_NETWORK,
    Collector,
    Context,
    Unavailable,
    is_external,
    is_temp,
    make_event,
    risk_of,
)

SOCKET_LIMIT = 400
BEACON_MIN_EVENTS = 6
BEACON_WINDOW = 3600.0
BEACON_MAX_CV = 0.2
BEACON_MIN_INTERVAL = 5.0
SPIKE_WINDOW = 30.0
SPIKE_THRESHOLD = 50
ALERT_COOLDOWN = 300.0


def is_beaconing(starts: list[float]) -> bool:
    """Regular gaps between new connections to one endpoint suggest a beacon."""
    if len(starts) < BEACON_MIN_EVENTS:
        return False
    ordered = sorted(starts)
    gaps = [
        later - earlier for earlier, later in zip(ordered, ordered[1:], strict=False)
    ]
    mean = statistics.fmean(gaps)
    if mean < BEACON_MIN_INTERVAL:
        return False
    return statistics.pstdev(gaps) / mean <= BEACON_MAX_CV


def _address(ip: str) -> str:
    return ip.split("%")[0][:45]


def _endpoint(ip: str, port: int) -> str:
    host = _address(ip)
    text = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return text[:64]


class NetworkMonitor(Collector):
    name = "rede"
    interval = 5.0

    def __init__(self, ctx: Context):
        super().__init__(ctx)
        self._established: set[tuple] = set()
        self._starts: dict[tuple[str, str, int], deque] = {}
        self._spikes: dict[str, deque] = {}
        self._alerts: dict[tuple, float] = {}
        self._primed = False

    def tick(self) -> None:
        try:
            connections = psutil.net_connections(kind="inet")
        except psutil.AccessDenied as error:
            raise Unavailable("sem permissão para listar sockets") from error
        now = time.time()
        sockets: list[dict] = []
        current: set[tuple] = set()
        new: list[dict] = []

        for conn in connections:
            if (
                conn.status != psutil.CONN_ESTABLISHED
                or not conn.laddr
                or not conn.raddr
            ):
                continue
            pid = conn.pid or 0
            key = (pid, conn.laddr.ip, conn.laddr.port, conn.raddr.ip, conn.raddr.port)
            if key in current:
                continue
            current.add(key)
            name, exe = self.ctx.describe(pid)
            external = is_external(conn.raddr.ip)
            tags = []
            if conn.raddr.port in C2_PORTS:
                tags.append("c2_port")
            if external and name.lower() in UNEXPECTED_NETWORK:
                tags.append("unexpected_network")
            if is_temp(exe):
                tags.append("temp_execution")
            tags = sorted(set(tags))
            sockets.append(
                {
                    "pid": pid,
                    "process": name[:128],
                    "status": "ESTABLISHED",
                    "local": _endpoint(conn.laddr.ip, conn.laddr.port),
                    "remote": _endpoint(conn.raddr.ip, conn.raddr.port),
                    "remote_ip": _address(conn.raddr.ip),
                    "remote_port": conn.raddr.port,
                    "external": external,
                    "risk": risk_of(tags),
                    "indicators": tags,
                }
            )
            if self._primed and key not in self._established:
                new.append(
                    {
                        "pid": pid,
                        "name": name,
                        "exe": exe,
                        "local_ip": _address(conn.laddr.ip),
                        "remote_ip": _address(conn.raddr.ip),
                        "remote_port": conn.raddr.port,
                        "external": external,
                        "tags": tags,
                        "now": now,
                    }
                )

        sockets.sort(key=lambda row: (-row["risk"], not row["external"]))
        self.ctx.inventory.set_sockets(sockets[:SOCKET_LIMIT], len(sockets))

        for conn in new:
            self._report(conn)
        if self._primed:
            self._check_beacons(now)
            self._check_spikes(now)
        self._established = current
        self._primed = True

    def _report(self, conn: dict) -> None:
        endpoint = _endpoint(conn["remote_ip"], conn["remote_port"])
        if conn["external"]:
            starts = self._starts.setdefault(
                (conn["name"], conn["remote_ip"], conn["remote_port"]), deque(maxlen=64)
            )
            starts.append(conn["now"])
            spikes = self._spikes.setdefault(conn["name"], deque(maxlen=512))
            spikes.append(conn["now"])
        item = make_event(
            "network_connection",
            f"{conn['name'] or 'processo desconhecido'} abriu conexão para {endpoint}",
            conn["tags"],
            pid=conn["pid"],
            process=conn["name"],
            image_path=conn["exe"],
            src_ip=conn["local_ip"],
            dst_ip=conn["remote_ip"],
            port=conn["remote_port"],
        )
        if item["priority"] == "candidate":
            self.ctx.emit(item)
        else:
            self.ctx.emit_routine("rede", item, per_minute=60)

    def _check_beacons(self, now: float) -> None:
        for endpoint_key in list(self._starts):
            starts = self._starts[endpoint_key]
            while starts and now - starts[0] > BEACON_WINDOW:
                starts.popleft()
            if not starts:
                del self._starts[endpoint_key]
                continue
            if not is_beaconing(list(starts)):
                continue
            alert = ("beacon", *endpoint_key)
            if now - self._alerts.get(alert, 0.0) < ALERT_COOLDOWN * 6:
                continue
            self._alerts[alert] = now
            name, remote_ip, remote_port = endpoint_key
            self.ctx.emit(
                make_event(
                    "network_connection",
                    f"Conexões periódicas de {name or 'processo desconhecido'} para "
                    f"{_endpoint(remote_ip, remote_port)} (possível beaconing)",
                    ["beaconing"],
                    process=name,
                    dst_ip=remote_ip,
                    port=remote_port,
                    count=len(starts),
                )
            )

    def _check_spikes(self, now: float) -> None:
        for name in list(self._spikes):
            times = self._spikes[name]
            while times and now - times[0] > SPIKE_WINDOW:
                times.popleft()
            if not times:
                del self._spikes[name]
                continue
            if len(times) < SPIKE_THRESHOLD:
                continue
            alert = ("spike", name)
            if now - self._alerts.get(alert, 0.0) < ALERT_COOLDOWN:
                continue
            self._alerts[alert] = now
            self.ctx.emit(
                make_event(
                    "network_connection",
                    f"{len(times)} conexões externas em {int(SPIKE_WINDOW)} s por "
                    f"{name or 'processo desconhecido'}",
                    ["connection_spike"],
                    process=name,
                    count=len(times),
                )
            )
