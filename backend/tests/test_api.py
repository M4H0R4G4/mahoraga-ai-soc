"""API integration on isolated SQLite with deterministic engine responses."""

import json
from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import queries, splunk
from app.main import app

AGENT = "agent-token-test-" + "x" * 16

BASE = datetime(2026, 1, 12, 12, tzinfo=UTC)


def mock_engine(request: httpx.Request):
    if request.url.path == "/health":
        return httpx.Response(200)
    events = json.loads(request.content)["events"]
    results = []
    for event in events:
        message = event["message"]
        if message == "fail":
            return httpx.Response(500)
        if message == "malformed":
            return httpx.Response(200, json={"results": []})
        benign = message == "normal"
        results.append(
            {
                "verdict": "FP" if benign else "TP",
                "category": "Benign" if benign else "Brute Force",
                "probability": 0.05 if benign else 0.95,
                "probabilities": {"Benign": 0.05, "Brute Force": 0.95},
                "severity": "Baixo" if benign else "Alto",
                "anomaly": 0.01 if benign else 0.9,
                "signals": [],
                "features": [{"name": "Ocorrências", "weight": 0.5}],
                "iocs": [event["src_ip"]] if event["src_ip"] else [],
                "narrative": "Evento de teste.",
            }
        )
    return httpx.Response(200, json={"results": results})


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setenv(
        "DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'isolated.db'}"
    )
    monkeypatch.setenv("AGENT_TOKEN", AGENT)
    monkeypatch.setenv("ADMIN_PASSWORD", "admin-pass-test")
    monkeypatch.setenv("ANALYST_PASSWORD", "analyst-pass-test")
    monkeypatch.setenv("JWT_SECRET", "test-key" * 5)
    with TestClient(app) as api:
        transport = httpx.MockTransport(mock_engine)
        app.state.client = httpx.AsyncClient(
            transport=transport, base_url="http://engine"
        )
        yield api
        api.portal.call(app.state.client.aclose)


def login(client, role="analyst"):
    data = {"username": role, "password": f"{role}-pass-test"}
    response = client.post("/api/auth/login", json=data)
    assert response.status_code == 200
    assert response.json()["role"] == role
    client.headers["Authorization"] = f"Bearer {response.json()['access_token']}"


def event(minutes=0, **kwargs):
    return {
        "timestamp": (BASE + timedelta(minutes=minutes)).isoformat(),
        "message": "Repeated failed login",
        "host": "srv-01",
        "src_ip": "192.0.2.12",
        "user": "ana",
        "criticality": 5,
        "count": 8,
        **kwargs,
    }


def upload(client, events):
    return client.post(
        "/api/ingest/upload", files={"file": ("events.json", json.dumps(events))}
    )


def test_auth_and_roles(client, monkeypatch):
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/stream").status_code == 401
    assert client.post("/api/auth/demo").status_code == 404
    bad = {"username": "admin", "password": "invalid"}
    assert client.post("/api/auth/login", json=bad).status_code == 401
    login(client)
    query = {"query": "search index=main"}
    assert client.post("/api/splunk/pull", json=query).status_code == 403
    assert client.post("/api/splunk/hec", json={"alert_id": 1}).status_code == 403

    async def no_rows(_query):
        return []

    monkeypatch.setattr(splunk, "pull", no_rows)
    login(client, "admin")
    assert client.post("/api/splunk/pull", json=query).json()["received"] == 0
    expired = jwt.encode(
        {
            "sub": "admin",
            "role": "admin",
            "iss": "mahoraga-ai-soc",
            "iat": 1,
            "exp": 10,
        },
        "test-key" * 5,
        algorithm="HS256",
    )
    client.headers["Authorization"] = f"Bearer {expired}"
    assert client.get("/api/overview").status_code == 401


def test_alert_cursor_and_counts_across_pages(client, monkeypatch):
    login(client)
    assert client.get("/api/alerts?before_id=0").status_code == 422
    assert client.get("/api/alerts?before_id=9").status_code == 404
    assert client.get("/api/overview").json()["periods"]["0"] == {
        "logs": 0,
        "fp": 0,
        "alerts": 0,
    }
    assert queries.PAGE_SIZE == 2000
    monkeypatch.setattr(queries, "PAGE_SIZE", 2)
    now = datetime.now(UTC)

    def row(hours, count, message="normal"):
        return event(
            timestamp=(now - timedelta(hours=hours)).isoformat(),
            count=count,
            message=message,
        )

    # A later batch fills a gap in the history and ties an existing timestamp.
    first = [row(190, 1), row(40, 2), row(2, 3), row(0.5, 4, "alarm")]
    assert upload(client, first).json()["inserted"] == 4
    assert upload(client, [row(12, 5, "alarm"), row(2, 6)]).json()["inserted"] == 2
    summary = client.get("/api/overview").json()
    assert summary["total_alerts"] == 6
    assert summary["periods"] == {
        "0": {"logs": 21, "fp": 12, "alerts": 6},
        "1": {"logs": 4, "fp": 0, "alerts": 1},
        "6": {"logs": 13, "fp": 9, "alerts": 3},
        "24": {"logs": 18, "fp": 9, "alerts": 4},
        "168": {"logs": 20, "fp": 11, "alerts": 5},
    }
    assert client.get("/api/alerts").json() == {"alerts": summary["alerts"]}
    page = summary["alerts"]
    for ids in ([4, 6], [3, 5], [2, 1]):
        assert [item["id"] for item in page] == ids
        page = client.get(f"/api/alerts?before_id={ids[-1]}").json()["alerts"]
    assert page == []


def test_restart_keeps_history_without_engine(client, monkeypatch):
    login(client)
    assert upload(client, [event()]).json()["inserted"] == 1
    summary = client.get("/api/overview").json()
    monkeypatch.setenv("AI_ENGINE_URL", "http://127.0.0.1:1")
    with monkeypatch.context() as overrides:
        overrides.setattr(app, "state", type(app.state)())
        with TestClient(app) as restarted:
            login(restarted)
            results = restarted.get("/api/overview").json()
            assert results["alerts"] == summary["alerts"]
            assert results["engine_online"] is False


def test_normalization_dedupe_and_atomic_failures(client):
    login(client)
    for message in ("fail", "malformed"):
        assert upload(client, [event(), event(2, message=message)]).status_code == 503
    assert upload(client, [event(), event(4, src_ip="invalid")]).status_code == 422
    assert client.get("/api/overview").json()["alerts"] == []
    data = [event(), event(), event(2, message="normal", count=4)]
    assert upload(client, data).json() == {
        "inserted": 2,
        "duplicates": 1,
        "received": 3,
        "incidents": 1,
    }
    assert upload(client, data).json()["duplicates"] == 3
    info = client.get("/api/overview").json()
    assert info["total_logs"] == 12
    assert info["total_fp"] == 4
    first, second = info["alerts"]
    assert first["incident_id"] is None and first["technique"] == ""
    assert second["technique"] == "T1110" and second["risk"] == 89
    assert info["incidents"][0]["alert_count"] == 1
    timeless = {"message": "normal", "source": "endpoint"}
    assert upload(client, timeless).json()["inserted"] == 1
    assert upload(client, timeless).json()["duplicates"] == 1


def test_correlation_event_time_and_behavior(client):
    login(client)
    prior = event(-60, dst_ip="10.0.0.1", count=2, message="normal")
    assert upload(client, prior).status_code == 200
    # Out of order, first link by host, next by source, then by user.
    batch = [
        event(50, user="rafa", host="srv-03", src_ip="192.0.2.14"),
        event(25, user="rafa", host="srv-02", src_ip="192.0.2.13"),
        event(6, src_ip="192.0.2.13"),
        event(dst_ip="10.0.0.2"),
    ]
    assert upload(client, batch).json()["incidents"] == 1
    chain = client.get("/api/incidents/1").json()
    assert chain["alert_count"] == 4
    first, second, _, fourth = [row["event"] for row in chain["alerts"]]
    assert first["baseline_count"] == 2 and first["unusual_peer"] == 1
    assert first["recent_count"] == 8 and second["recent_count"] == 16
    assert fourth["unusual_user"] == 1
    assert upload(client, event(4)).json()["incidents"] == 1
    assert client.get("/api/incidents/1").json()["alert_count"] == 5
    assert upload(client, event(100)).json()["incidents"] == 1
    assert len(client.get("/api/overview").json()["incidents"]) == 2
    assert (
        client.patch("/api/incidents/2", json={"status": "resolved"}).status_code == 200
    )
    assert upload(client, event(101)).json()["incidents"] == 1
    assert len(client.get("/api/overview").json()["incidents"]) == 3


def test_report_snapshot_and_exports(client):
    login(client)
    tricky = event(message="login\n<data> [link](sample)")
    upload(client, [tricky, event(1)])
    assert client.get("/api/incidents/7").status_code == 404
    assert client.patch("/api/incidents/1", json={"status": "bad"}).status_code == 422
    assert (
        client.patch("/api/incidents/1", json={"status": "investigating"}).status_code
        == 200
    )
    report = client.post("/api/incidents/1/reports").json()
    assert report["incident_id"] == 1
    assert upload(client, event(2)).status_code == 200
    details = client.get("/api/reports/1").json()
    assert "Em investigação" in details["summary"]
    assert len(details["timeline"]) == 2
    assert details["techniques"] == ["T1110 - Brute Force (Credential Access)"]
    assert details["iocs"] == ["192.0.2.12"]
    md = client.get("/api/reports/1?format=md").text
    assert "## Linha do tempo" in md and "<data>" not in md and "[link](" not in md
    pdf = client.get("/api/reports/1?format=pdf")
    assert pdf.content.startswith(b"%PDF-") and pdf.content.rstrip().endswith(b"%%EOF")
    assert client.get("/api/reports/1?format=html").status_code == 422


def agent_headers(token=AGENT):
    return {"Authorization": f"Bearer {token}"}


def live_row(**fields):
    return {
        "timestamp": (datetime.now(UTC) - timedelta(seconds=5)).isoformat(),
        "event_type": "process_create",
        "priority": "candidate",
        "host": "ws-fin-07",
        "user": "ana",
        "pid": 4120,
        "ppid": 3300,
        "process": "powershell.exe",
        "parent_name": "winword.exe",
        "image_path": r"C:\Windows\System32\powershell.exe",
        "sha256": "a" * 64,
        "command_line": "powershell.exe -enc SQBFAFgA",
        "message": "Processo powershell.exe iniciado por winword.exe",
        "indicators": ["encoded_command", "suspicious_parent", "tag_desconhecida"],
        "ancestors": ["winword.exe(3300)"],
        "criticality": 4,
        **fields,
    }


def heartbeat_body(**fields):
    return {
        "agent_id": "agent-ws-fin-07",
        "hostname": "ws-fin-07",
        "os": "Windows 11",
        "ip": "10.0.0.7",
        "agent_version": "1.0.0",
        "response_enabled": False,
        "criticality": 4,
        "cpu_percent": 12.5,
        "memory_percent": 40,
        "process_count": 1,
        "socket_count": 0,
        "collectors": {"process": "ok", "os_logs": "sem acesso ao canal Security"},
        "processes": [
            {
                "pid": 4120,
                "ppid": 3300,
                "name": "powershell.exe",
                "user": "ana",
                "cpu_percent": 1.5,
                "memory_mb": 80,
                "create_time": 1765700000.5,
                "exe": r"C:\Windows\System32\powershell.exe",
                "cmdline": "powershell.exe -enc SQBFAFgA",
                "risk": 90,
                "indicators": ["encoded_command"],
            }
        ],
        "sockets": [],
        **fields,
    }


def test_agent_endpoints_require_token(client):
    live = {"agent_id": "agent-ws-fin-07", "events": [live_row()]}
    assert client.post("/api/v1/ingest/live", json=live).status_code == 401
    wrong = agent_headers("wrong-token")
    assert client.post("/api/v1/agent/heartbeat", json=heartbeat_body(), headers=wrong).status_code == 401


def test_live_telemetry_persists_only_candidates(client):
    routine = [
        live_row(
            priority="routine",
            message="Processo explorer.exe iniciado",
            process="explorer.exe",
            pid=1200,
            indicators=[],
            command_line="",
            sha256="",
            ancestors=[],
        ),
        live_row(priority="routine", message="Processo chrome.exe iniciado", pid=5000, indicators=[]),
    ]
    body = {"agent_id": "agent-ws-fin-07", "events": [live_row(), *routine]}
    response = client.post("/api/v1/ingest/live", json=body, headers=agent_headers())
    assert response.status_code == 200
    assert response.json() == {
        "received": 3,
        "inserted": 1,
        "duplicates": 0,
        "incidents": 1,
        "routine": 2,
    }
    login(client)
    overview = client.get("/api/overview").json()
    assert overview["total_alerts"] == 1
    event = overview["alerts"][0]["event"]
    assert event["source"] == "endpoint" and event["event_type"] == "process_create"
    assert event["pid"] == 4120 and event["sha256"] == "a" * 64
    assert event["indicators"] == ["encoded_command", "suspicious_parent"]
    assert "priority" not in event
    assert client.post("/api/v1/ingest/live", json=body, headers=agent_headers()).json()["duplicates"] == 1


def test_response_command_lifecycle(client):
    login(client)
    beat = client.post(
        "/api/v1/agent/heartbeat", json=heartbeat_body(), headers=agent_headers()
    )
    assert beat.json()["commands"] == []
    request = {
        "action": "terminate_process",
        "pid": 4120,
        "create_time": 1765700000.5,
        "process": "powershell.exe",
        "confirm": True,
    }
    url = "/api/v1/agents/agent-ws-fin-07/commands"
    assert client.post(url, json=request).status_code == 409
    client.post(
        "/api/v1/agent/heartbeat",
        json=heartbeat_body(response_enabled=True),
        headers=agent_headers(),
    )
    assert client.post(url, json={**request, "confirm": False}).status_code == 422
    created = client.post(url, json=request)
    assert created.status_code == 200 and created.json()["status"] == "pending"
    command_id = created.json()["id"]
    issued = client.post(
        "/api/v1/agent/heartbeat",
        json=heartbeat_body(response_enabled=True),
        headers=agent_headers(),
    ).json()["commands"]
    assert issued == [
        {
            "id": command_id,
            "action": "terminate_process",
            "pid": 4120,
            "create_time": 1765700000.5,
            "process": "powershell.exe",
        }
    ]
    done = client.post(
        f"/api/v1/agent/commands/{command_id}/result",
        json={"agent_id": "agent-ws-fin-07", "status": "done", "message": "Encerrado."},
        headers=agent_headers(),
    )
    assert done.json()["status"] == "done"
    detail = client.get("/api/v1/agents/agent-ws-fin-07").json()
    assert detail["online"] is True
    assert detail["processes"][0]["pid"] == 4120
    assert detail["commands"][0]["status"] == "done"
    assert client.get("/api/v1/agents").json()["agents"][0]["hostname"] == "ws-fin-07"


def test_websocket_authenticates_and_streams_host_updates(client):
    login(client)
    token = client.headers["Authorization"].split()[1]
    with client.websocket_connect("/ws/telemetry") as ws:
        ws.send_json({"token": token})
        assert ws.receive_json()["type"] == "ready"
        assert ws.receive_json()["type"] == "hosts"
        client.post(
            "/api/v1/agent/heartbeat", json=heartbeat_body(), headers=agent_headers()
        )
        message = ws.receive_json()
        assert message["type"] == "host"
        assert message["agent"]["hostname"] == "ws-fin-07"
    with client.websocket_connect("/ws/telemetry") as ws:
        ws.send_json({"token": "forged"})
        with pytest.raises(WebSocketDisconnect) as error:
            ws.receive_json()
        assert error.value.code == 4401
