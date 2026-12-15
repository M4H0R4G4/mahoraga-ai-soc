import asyncio
import json

import httpx
import pytest

from app import splunk
from app.ingest import normalize

BASE = "https://splunk.example.org:8089"
HEC = "https://splunk.example.org:8088/services/collector/event"


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("SPLUNK_URL", BASE)
    monkeypatch.setenv("SPLUNK_HEC_URL", HEC)
    monkeypatch.setenv("SPLUNK_TOKEN", "search-token-test")
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", "hec-token-test")
    client = httpx.AsyncClient

    def stub(transport):
        monkeypatch.setattr(
            httpx, "AsyncClient", lambda **kw: client(transport=transport, **kw)
        )

    return stub


def test_status_reports_configuration_only(monkeypatch, configured):
    monkeypatch.delenv("SPLUNK_URL", raising=False)
    assert splunk.status() == {"configured": False}
    monkeypatch.setenv("SPLUNK_URL", BASE)
    monkeypatch.setenv("SPLUNK_HEC_URL", HEC)
    monkeypatch.setenv("SPLUNK_TOKEN", "search-token-test")
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", "hec-token-test")
    assert splunk.status() == {"configured": True}


def test_search_and_hec_roundtrip_with_real_protocol_shapes(configured):
    received = {}

    def handler(request: httpx.Request):
        if request.url.path == "/services/search/v2/jobs/export":
            assert request.headers["Authorization"] == "Bearer search-token-test"
            row = {"result": {"message": "FW check", "host": "fw-02", "_time": "1"}}
            return httpx.Response(200, content=json.dumps(row).encode())
        received["body"] = request.content
        assert request.headers["Authorization"] == "Splunk hec-token-test"
        return httpx.Response(200, content=b'{"text":"Success","code":0}')

    configured(httpx.MockTransport(handler))

    async def run():
        rows = await splunk.pull("search index=main earliest=-24h | head 2")
        assert normalize(rows[0])["host"] == "fw-02"
        event = normalize({"message": "FW application check", "host": "fw-02"}, "firewall")
        event.pop("_timestamp_inferred")
        assert await splunk.send_hec([event]) == 1

    asyncio.run(run())
    envelope = json.loads(received["body"].splitlines()[0])
    assert envelope["host"] == "fw-02" and envelope["sourcetype"] == "firewall"


def test_spl_rejects_out_of_grammar():
    for query in (
        "search",
        "search index=main | stats count",
        "search index=main\n",
        "search index=* | head 999",
        "search index=main host=a host=b",
        "search index=main | head 2 | head 1",
        "search index=main extra=field",
    ):
        with pytest.raises(ValueError):
            asyncio.run(splunk.pull(query))


@pytest.mark.parametrize(
    "status,body",
    (
        (401, b"private"),
        (200, b"not json"),
        (200, b'{"messages":[{"type":"ERROR"}]}'),
    ),
)
def test_auth_errors_and_invalid_payloads(configured, status, body):
    configured(httpx.MockTransport(lambda req: httpx.Response(status, content=body)))
    with pytest.raises(splunk.SplunkError) as error:
        asyncio.run(splunk.pull("search index=main"))
    assert "private" not in str(error.value)
    with pytest.raises(splunk.SplunkError):
        asyncio.run(splunk.send_hec([{"message": "ok"}]))


def test_remote_plaintext_is_refused(monkeypatch, configured):
    monkeypatch.setenv("SPLUNK_URL", "http://external.example.org:8089")
    assert not splunk.status()["configured"]
    with pytest.raises(splunk.SplunkError):
        asyncio.run(splunk.pull("search index=main"))


def test_preview_filtered_and_final_results_honored(configured):
    data = b'{"preview":true,"result":{"message":"preview"}}\n{"results":[{"message":"done"}]}'
    configured(httpx.MockTransport(lambda req: httpx.Response(200, content=data)))
    assert asyncio.run(splunk.pull("search index=main")) == [{"message": "done"}]
