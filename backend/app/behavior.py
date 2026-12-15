"""Compute historical features without using future rows from the same batch."""

from collections import Counter, defaultdict, deque
from datetime import timedelta

from sqlalchemy import or_, select

from .correlation import UNKNOWN, instant
from .database import Event

LOOKBACK = timedelta(days=7)
RECENT = timedelta(minutes=15)


class History:
    def __init__(self):
        self.rows = deque()
        self.recent = deque()
        self.volume = Counter()
        self.recent_volume = Counter()
        self.buckets = defaultdict(Counter)
        self.peers = defaultdict(Counter)
        self.users = defaultdict(Counter)

    def record(self, row):
        self.rows.append(row)
        self.recent.append(row)
        self.recent_volume[row.host] += row.occurrences
        if row.dst_ip:
            self.peers[row.host][row.dst_ip] += 1
        self.users[row.username][row.host] += 1

    def enrich(self, event):
        ts = instant(event.observed_at)
        while self.recent and instant(self.recent[0].observed_at) < ts - RECENT:
            row = self.recent.popleft()
            self.recent_volume[row.host] -= row.occurrences
            self.volume[row.host] += row.occurrences
            bucket = int(instant(row.observed_at).timestamp()) // 900
            self.buckets[row.host][bucket] += 1

        while self.rows and instant(self.rows[0].observed_at) < ts - LOOKBACK:
            row = self.rows.popleft()
            self.volume[row.host] -= row.occurrences
            decrement(
                self.buckets[row.host], int(instant(row.observed_at).timestamp()) // 900
            )
            if row.dst_ip:
                decrement(self.peers[row.host], row.dst_ip)
            decrement(self.users[row.username], row.host)

        host = event.host
        user = event.username
        known_host = host.casefold() not in UNKNOWN
        known_user = user.casefold() not in UNKNOWN
        peer = event.dst_ip
        peers = self.peers[host]
        hosts = self.users[user]
        event.payload.update(
            recent_count=event.occurrences
            + (self.recent_volume[host] if known_host else 0),
            baseline_count=(self.volume[host] / max(1, len(self.buckets[host])))
            if known_host
            else 0,
            unusual_peer=int(bool(known_host and peer and peers and peer not in peers)),
            unusual_user=int(
                bool(known_user and known_host and hosts and host not in hosts)
            ),
        )
        self.record(event)


def decrement(counts, key):
    counts[key] -= 1
    if not counts[key]:
        del counts[key]


async def enrich_batch(session, events: list[Event]):
    # Average of previously active 15-minute intervals. The most recent
    # 15 minutes are reserved for the spike detector, outside the baseline.
    history = History()
    query = (
        select(
            Event.observed_at,
            Event.host,
            Event.username,
            Event.dst_ip,
            Event.occurrences,
        )
        .where(
            Event.observed_at.between(
                events[0].observed_at - LOOKBACK, events[-1].observed_at
            ),
            or_(
                Event.host.in_({e.host for e in events}),
                Event.username.in_({e.username for e in events}),
            ),
        )
        .order_by(Event.observed_at)
    )
    index = 0
    async for row in await session.stream(query.execution_options(yield_per=1000)):
        while index < len(events) and events[index].observed_at < instant(
            row.observed_at
        ):
            history.enrich(events[index])
            index += 1
        history.record(row)
    for event in events[index:]:
        history.enrich(event)
