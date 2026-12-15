"""Contratos das assinaturas, do treino a partir de corpus real e da inferência."""

import json
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

import main
from telemetry import ZONE
from train import MIN_ROWS, read_corpus, train

ENCODED = (
    "powershell.exe -NoProfile -EncodedCommand "
    "SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApAC4A"
)
SHA = "a" * 64


def endpoint(**fields) -> dict:
    base = {
        "timestamp": datetime(2026, 12, 14, 14, 5, tzinfo=ZONE).isoformat(),
        "source": "endpoint",
        "host": "ws-fin-07",
        "user": "ana",
        "src_ip": "",
        "dst_ip": "",
        "port": 0,
        "bytes": 0,
        "action": "process_create",
        "message": "Processo powershell.exe iniciado por winword.exe",
        "criticality": 4,
        "geo": "Rede local",
        "reputation": "Desconhecida",
        "count": 1,
        "recent_count": 1,
        "baseline_count": 1,
        "event_type": "process_create",
        "pid": 4120,
        "ppid": 3300,
        "process": "powershell.exe",
        "parent_name": "winword.exe",
        "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "command_line": "",
        "indicators": [],
    }
    return {**base, **fields}


def siem(message: str, **fields) -> dict:
    plain = {
        "source": "siem",
        "action": "",
        "event_type": "",
        "pid": 0,
        "ppid": 0,
        "process": "",
        "parent_name": "",
        "image_path": "",
    }
    return endpoint(**{**plain, "message": message, **fields})


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "MODEL_PATH", tmp_path / "missing.joblib")
    with TestClient(main.app) as connection:
        yield connection


def test_rules_mode_without_trained_model(client):
    assert client.get("/health").json() == {
        "status": "ok",
        "mode": "rules",
        "trained_rows": 0,
    }


def test_real_endpoint_chains_map_to_attack_techniques(client):
    examples = [
        endpoint(
            command_line=ENCODED,
            indicators=["encoded_command", "suspicious_parent"],
            sha256=SHA,
        ),
        endpoint(
            process="payload.exe",
            image_path=r"C:\Users\ana\AppData\Local\Temp\payload.exe",
            indicators=["temp_execution"],
            command_line=r"C:\Users\ana\AppData\Local\Temp\payload.exe",
        ),
        endpoint(
            event_type="logon_failure",
            action="failure",
            message="Falha de logon da conta ana",
            count=40,
            process="",
            indicators=["failed_logon"],
        ),
        endpoint(
            process="python.exe",
            parent_name="explorer.exe",
            message="Processo python.exe iniciado por explorer.exe",
            indicators=[],
        ),
        endpoint(
            event_type="file_burst",
            action="mass_file_change",
            message="Alteração em massa em Documents",
            process="",
            indicators=["mass_file_change", "high_entropy"],
        ),
        endpoint(
            event_type="network_connection",
            process="cmd.exe",
            dst_ip="203.0.113.50",
            port=4444,
            bytes=1200,
            indicators=["c2_port", "unexpected_network"],
        ),
    ]
    response = client.post("/analyze", json={"events": examples})
    assert response.status_code == 200
    rows = response.json()["results"]
    assert [row["category"] for row in rows] == [
        "Malware Execution",
        "Malware Execution",
        "Brute Force",
        "Benign",
        "Ransomware",
        "Command and Control",
    ]
    assert [row["verdict"] for row in rows] == ["TP", "TP", "TP", "FP", "TP", "TP"]
    for row in rows:
        assert 0 <= row["probability"] <= 1
        assert sum(row["probabilities"].values()) == pytest.approx(1)
        assert 0 <= row["anomaly"] <= 1
        assert row["narrative"]
    assert SHA in rows[0]["iocs"]
    assert any("codificado" in f["name"] for f in rows[0]["features"])


def test_single_or_benign_events_stay_below_threshold(client):
    examples = [
        siem("Successful login MFA approved", action="success", port=443, count=1),
        siem("Failed login attempt", action="failure", port=22, count=1),
    ]
    rows = client.post("/analyze", json={"events": examples}).json()["results"]
    assert [row["verdict"] for row in rows] == ["FP", "FP"]
    assert rows[0]["category"] == "Benign"


def test_text_rules_keep_siem_uploads_working(client):
    rows = client.post(
        "/analyze",
        json={
            "events": [
                siem("Firewall multiple denied connections port scan", port=8888),
                siem("Possible data exfiltration C2 channel detected", port=443),
                siem("Repeated failed login SSH authentication failure", count=60, port=22),
            ]
        },
    ).json()["results"]
    assert [row["category"] for row in rows] == [
        "Network Discovery",
        "Data Exfiltration",
        "Brute Force",
    ]


def test_encoded_command_is_high_severity_without_trained_model(client):
    rows = client.post(
        "/analyze", json={"events": [endpoint(command_line=ENCODED)]}
    ).json()["results"]
    assert rows[0]["verdict"] == "TP"
    assert rows[0]["severity"] in {"Alto", "Crítico"}


def test_input_contract_rejects_unknown_and_invalid_fields(client):
    bad_digest = endpoint(sha256="not-a-hash")
    unknown = endpoint(unexpected_field=1)
    for item in (bad_digest, unknown):
        response = client.post("/analyze", json={"events": [item]})
        assert response.status_code == 422


def fixture_corpus(path):
    """Corpus pequeno de teste, no formato do JSONL exportado. Não é usado pelo produto."""
    templates = [
        (endpoint(command_line=ENCODED, indicators=["encoded_command"]), "Malware Execution", "Alto"),
        (endpoint(process="payload.exe", indicators=["temp_execution"]), "Malware Execution", "Alto"),
        (endpoint(event_type="logon_failure", action="failure", count=40, process="", indicators=["failed_logon"]), "Brute Force", "Alto"),
        (endpoint(event_type="file_burst", action="mass_file_change", process="", indicators=["mass_file_change", "high_entropy"]), "Ransomware", "Crítico"),
        (endpoint(event_type="network_connection", process="cmd.exe", dst_ip="203.0.113.50", port=4444, indicators=["c2_port"]), "Command and Control", "Alto"),
        (endpoint(message="Processo explorer.exe iniciado", process="explorer.exe"), "Benign", "Baixo"),
        (endpoint(message="Processo chrome.exe iniciado", process="chrome.exe", parent_name="explorer.exe"), "Benign", "Baixo"),
    ]
    rows = []
    for n in range(MIN_ROWS // len(templates) + 1):
        for index, (template, category, level) in enumerate(templates):
            event = {**template, "pid": 1000 + n * 10 + index, "host": f"ws-{n % 9:02d}"}
            rows.append({"event": event, "category": category, "severity": level})
    path.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
    return len(rows)


def test_trainer_refuses_small_or_single_class_corpora(tmp_path):
    corpus = tmp_path / "small.jsonl"
    corpus.write_text(
        json.dumps({"event": endpoint(), "category": "Benign", "severity": "Baixo"}),
        encoding="utf-8",
    )
    events, categories, severities, skipped = read_corpus(corpus)
    assert (len(events), skipped) == (1, 0)
    with pytest.raises(SystemExit):
        train(events, categories, severities, tmp_path / "engine.joblib")


def test_trained_model_is_used_when_real_corpus_exists(tmp_path, monkeypatch):
    corpus = tmp_path / "corpus.jsonl"
    count = fixture_corpus(corpus)
    events, categories, severities, skipped = read_corpus(corpus)
    assert skipped == 0 and len(events) == count
    artifact = tmp_path / "engine.joblib"
    train(events, categories, severities, artifact)
    monkeypatch.setattr(main, "MODEL_PATH", artifact)
    with TestClient(main.app) as connection:
        assert connection.get("/health").json()["mode"] == "ml"
        rows = connection.post(
            "/analyze", json={"events": [endpoint(command_line=ENCODED)]}
        ).json()["results"]
    assert rows[0]["verdict"] == "TP"
