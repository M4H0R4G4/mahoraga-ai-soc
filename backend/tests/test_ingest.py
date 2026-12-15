import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.ingest import MAX_BYTES, MAX_EVENTS, normalize, parse_file

EXAMPLES = Path(__file__).resolve().parent / "fixtures"


def test_examples():
    def read(filename):
        return [
            normalize(r)
            for r in parse_file(filename, (EXAMPLES / filename).read_bytes())
        ]

    endpoint = read("endpoint.json")
    assert {e["source"] for e in endpoint} == {"endpoint"}
    assert {e["host"] for e in endpoint} == {"ws-fin-08"}
    assert endpoint[0]["port"] == 3389
    assert endpoint[0]["reputation"] == "Interna"
    assert endpoint[1]["action"] == "Successful login"
    assert "powershell.exe" in endpoint[2]["message"]
    fw = read("firewall.csv")
    assert fw[0]["source"] == "firewall" and fw[0]["bytes"] == 523_900_000
    assert fw[0]["geo"] == "Rede local"
    assert fw[1]["port"] == 8080 and fw[1]["action"] == "deny"
    auth = read("auth.syslog")
    assert auth[0]["host"] == "sso-sp-04" and auth[0]["user"] == "marina"
    assert auth[1]["timestamp"] == "2026-12-13T02:20:05+00:00"
    assert auth[1]["user"] == "paulo" and auth[1]["count"] == 35


def test_splunk_wrappers_utc_and_ecs():
    raw = {"message": "outbound", "source": {"ip": "10.0.0.1"}, "destination.port": 443}
    result = {
        "sourcetype": "pan:traffic",
        "host": "fw",
        "_raw": json.dumps(raw),
        "_time": 1714489200,
    }
    a = normalize({"result": result})
    b = normalize({"host": "fw", "time": "1714489200000", "event": raw}, "firewall")
    assert a == b
    assert a["timestamp"] == datetime.fromtimestamp(1714489200, UTC).isoformat()
    assert a["src_ip"] == "10.0.0.1" and a["port"] == 443


def test_platform_specific_fields():
    fw = normalize(
        {
            "_raw": "Dec 12 01:00:00 fw kernel: [UFW BLOCK] SRC=10.0.0.2 DST=10.0.0.3 LEN=60 PROTO=TCP DPT=8080"
        }
    )
    assert (fw["source"], fw["action"], fw["port"], fw["bytes"]) == (
        "firewall",
        "block",
        8080,
        60,
    )
    ssh = normalize(
        {
            "message": "sshd[128]: Failed password for invalid user test from 10.0.0.2 port 58000 ssh2"
        }
    )
    assert (ssh["user"], ssh["src_ip"], ssh["action"], ssh["port"]) == (
        "test",
        "10.0.0.2",
        "Failed login",
        0,
    )
    sysmon = normalize(
        {"winlog": {"event_id": 1, "event_data": {"CommandLine": "app.exe"}}}
    )
    assert sysmon["source"] == "endpoint"
    assert "app.exe" in sysmon["message"]


def test_jsonl_timestamps_and_sanitization():
    payload = b'{"host":"srv","message":"<b>foo</b>\\r\\nbar\\u0000\\u202e"}\n{"message":"ok"}'
    rows = parse_file("file.jsonl", payload)
    assert len(rows) == 2
    event = normalize(rows[0])
    assert event["_timestamp_inferred"]
    assert not any(
        c in event["message"] for c in ("<", ">", "\r", "\n", "\x00", "\u202e")
    )
    assert "bar" in event["message"]
    assert (
        normalize({"message": "test", "src_ip": "2606:4700::1111"})["reputation"]
        == "Não avaliada"
    )


@pytest.mark.parametrize(
    "filename,content",
    [
        ("alerts.json", b"[]"),
        ("alerts.json", b"[1]"),
        ("alerts.json", b"not json"),
        ("alerts.json", b"\xff\xff\x01"),
        ("alerts.json", b"[" * 2000),
        ("alerts.jsonl", b"{}\n" * (MAX_EVENTS + 1)),
        ("alerts.csv", b"host,host\na,b"),
        ("alerts.csv", b"host,message\na"),
        ("alerts.log", b"invalid event"),
        ("alerts.log", b"<200>Dec 12 01:02:03 host body"),
        ("alerts.txt", b"x" * (MAX_BYTES + 1)),
        ("alerts.bin", b"{}"),
    ],
)
def test_invalid_batches_rejected(filename, content):
    with pytest.raises(ValueError):
        parse_file(filename, content)


@pytest.mark.parametrize(
    "bad",
    [
        {"timestamp": "not a date"},
        {"host": "x" * 129},
        {"message": "x" * 4097},
        {"message": []},
        {"src_ip": "bad"},
        {"dst_ip": "fe80::1%eth0"},
        {"port": 65536},
        {"count": "0"},
        {"criticality": 6},
        {"bytes": -1},
        {"message": ""},
    ],
)
def test_invalid_fields_rejected(bad):
    with pytest.raises(ValueError):
        normalize({"message": "msg", **bad})
