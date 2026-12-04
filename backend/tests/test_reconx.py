import importlib
import time
from io import BytesIO
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from reconx import accounts, auth, policy, scanner
from reconx.db import Base, User

api = importlib.import_module("reconx.app")
PAYLOAD = Path(__file__).with_name("nmap_loopback.xml").read_bytes()
HEADERS = {"x-reconx-request": "1"}
PASSWORD = "example-long-test-password"


@pytest.fixture
def client(tmp_path, monkeypatch):
    db = create_engine(f"sqlite:///{(tmp_path / 'tests.sqlite').as_posix()}")
    Base.metadata.create_all(db)
    factory = sessionmaker(db, expire_on_commit=False)
    monkeypatch.setattr(accounts, "Session", factory)
    monkeypatch.setattr(scanner, "Session", factory)
    monkeypatch.setattr(accounts, "attempts", accounts.OrderedDict())
    monkeypatch.setenv("RECONX_SCOPES", policy.DEFAULT_SCOPES)
    monkeypatch.setenv("RECONX_MAIL_MODE", "disabled")
    with factory.begin() as session:
        hashed = auth.password_hash(PASSWORD)
        session.add_all([User(username="operator", password_hash=hashed), User(username="separate", password_hash=hashed)])
    with TestClient(api.app, headers=HEADERS) as test_client:
        yield test_client
    db.dispose()


def signin(client, username="operator"):
    response = client.post("/api/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200
    assert "HttpOnly" in response.headers["set-cookie"] and "SameSite=strict" in response.headers["set-cookie"]


def target(client, address="127.0.0.1", **overrides):
    return client.post("/api/targets", json={"name": "Loopback lab", "address": address,
                       "authorization": "Approved local fixture", "approved": True, **overrides})


def wait(client, id):
    for _ in range(80):
        response = client.get(f"/api/scans/{id}")
        result = response.json()
        if result["status"] not in {"queued", "running"}:
            return result
        time.sleep(.05)
    pytest.fail("Worker did not finish")


def test_auth_scope_and_isolation(client):
    assert client.get("/api/health").json() == {"status": "ok"}
    assert client.get("/api/assets").status_code == 401
    missing_csrf = client.post("/api/login", json={}, headers={"x-reconx-request": "bad"})
    assert missing_csrf.status_code == 403
    assert client.post("/api/login", json={"username": "operator", "password": "incorrect"}).status_code == 401
    signin(client)
    assert target(client, "8.8.8.8").status_code == 422
    assert target(client, "192.168.0.0/23").status_code == 422
    assert target(client, "127.0.0.1 -A").status_code == 422
    assert client.post("/api/targets", json={"name": "Test", "address": "127.0.0.1",
                       "authorization": "Authorized", "approved": False}).status_code == 422
    assert target(client).status_code == 201
    assert len(client.get("/api/targets").json()) == 1
    assert client.post("/api/logout", json={}).status_code == 200
    assert client.get("/api/session").status_code == 401
    signin(client, "separate")
    assert client.get("/api/targets").json() == []


def test_scope_rebinding_and_port_validation(monkeypatch):
    answers = ["192.168.1.10"]
    monkeypatch.setattr(policy, "resolver", lambda: SimpleNamespace(
        resolve=lambda *_args, **_options: [SimpleNamespace(address=ip) for ip in answers]))
    assert policy.resolve_scope("lab.example") == ["192.168.1.10"]
    answers[:] = ["192.168.1.11"]
    with pytest.raises(ValueError, match="outside"):
        policy.resolve_scope("lab.example", ["192.168.1.10/32"])
    answers[:] = ["192.168.1.10", "203.0.113.2"]
    with pytest.raises(ValueError, match="outside"):
        policy.resolve_scope("lab.example")
    assert policy.port_selection("83,80-82,82") == "80,81,82,83"
    for value in ["0", "900-1", "1-257", "1,-A", "65536"]:
        with pytest.raises(ValueError):
            policy.port_selection(value)


def test_parse_and_risk():
    hosts = scanner.parse_xml(PAYLOAD, ["127.0.0.1"])
    assert hosts[0].ip == "127.0.0.1"
    port = hosts[0].ports[0]
    assert port["service"]["method"] == "probed"
    assert scanner.classify(port, port["service"])["severity"] == "informational"
    assert scanner.classify(port, {"name": "telnet", "method": "probed"})["category"] == "potential_concern"
    assert scanner.classify(port, {"name": "telnet", "method": "table"})["category"] == "observed_exposure"
    with pytest.raises(ValueError, match="outside"):
        scanner.parse_xml(PAYLOAD, ["192.168.1.0/24"])
    with pytest.raises(ValueError, match="completed"):
        scanner.parse_xml(PAYLOAD.replace(b'exit="success"', b'exit="error"'), ["127.0.0.1"])


def test_dns_record_types_and_reverse_lookup_bound(monkeypatch):
    queries = []

    def answer(query, kind, *, search):
        assert search is False
        queries.append((query, kind))
        record = SimpleNamespace(to_text=lambda: f"{kind} fixture")
        return type("Answer", (list,), {"rrset": SimpleNamespace(ttl=60)})([record])

    monkeypatch.setattr(scanner, "resolver", lambda: SimpleNamespace(resolve=answer))
    messages = []
    records = scanner.dns_records("lab.example", [f"192.168.1.{number}" for number in range(1, 35)],
                                  Event(), messages.append)
    assert [record["kind"] for record in records[:6]] == ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
    assert len(records) == 38
    assert queries[6] == ("1.1.168.192.in-addr.arpa.", "PTR")
    assert queries[-1] == ("32.1.168.192.in-addr.arpa.", "PTR")
    assert "first 32" in messages[0]


def test_workflow_and_pdf(client, monkeypatch):
    calls = []

    def run(destinations, cancel, ports=None, identify=False):
        calls.append((destinations, ports, identify))
        results = scanner.parse_xml(PAYLOAD, destinations)
        if ports is None:
            results[0].ports.clear()
        return results

    monkeypatch.setattr(scanner, "nmap", run)
    record = SimpleNamespace(to_text=lambda: "lab.example.")
    monkeypatch.setattr(scanner, "resolver", lambda: SimpleNamespace(resolve=lambda *_, **_kw:
        type("Answer", (list,), {"rrset": SimpleNamespace(ttl=60)})([record])))
    signin(client)
    registered = target(client).json()
    form = {"name": "Lab baseline", "target_id": registered["id"], "profile": "standard", "ports": "8080-8081",
            "identify": True, "dns": True, "approved": True}
    scan = client.post("/api/scans", json=form)
    assert scan.status_code == 201
    result = wait(client, scan.json()["id"])
    assert result["status"] == "completed", result
    assert result["hosts"][0]["ports"][0]["service"]["name"] == "http"
    assert calls == [(["127.0.0.1"], None, False), (["127.0.0.1"], "8080,8081", True)]
    assert client.get("/api/dns").json()[0]["kind"] == "PTR"
    assert client.get("/api/dashboard").json()["ports"] == 1
    second = client.post("/api/scans", json={**form, "name": "Follow-up"}).json()
    assert wait(client, second["id"])["status"] == "completed"
    assert len(client.get("/api/assets").json()[0]["history"]) == 2
    assert client.get(f"/api/scans/{second['id']}/compare/{result['id']}").json() == []
    report = client.post("/api/reports", json={"scan_id": result["id"], "kind": "technical"}).json()
    response = client.get(f"/api/reports/{report['id']}/pdf")
    assert response.headers["content-type"] == "application/pdf"
    reader = PdfReader(BytesIO(response.content))
    assert len(reader.pages) >= 2
    assert "Detailed Technical Findings" in " ".join(reader.pages[0].extract_text().split())
    assert "8080/tcp" in "".join(page.extract_text() for page in reader.pages)
    client.post("/api/logout", json={})
    signin(client, "separate")
    assert client.get(f"/api/reports/{report['id']}/pdf").status_code == 404
    assert client.get(f"/api/scans/{result['id']}").status_code == 404


def test_running_and_queued_cancel(client, monkeypatch):
    started = Event()

    def run(_destinations, cancel):
        started.set()
        assert cancel.wait(3)
        scanner.check_cancel(cancel)

    monkeypatch.setattr(scanner, "nmap", run)
    signin(client)
    registered = target(client).json()
    form = {"name": "Cancelable", "target_id": registered["id"], "profile": "quick", "approved": True}
    first = client.post("/api/scans", json=form).json()
    assert started.wait(2)
    second = client.post("/api/scans", json=form).json()
    assert client.post(f"/api/scans/{second['id']}/cancel", json={}).status_code == 200
    assert client.post(f"/api/scans/{first['id']}/cancel", json={}).status_code == 200
    assert wait(client, first["id"])["status"] == "cancelled"
    assert wait(client, second["id"])["status"] == "cancelled"
    assert client.get("/api/assets").json() == []


def test_worker_failure(client, monkeypatch):
    def fail(*_):
        raise ValueError("Nmap executable unavailable.")

    monkeypatch.setattr(scanner, "nmap", fail)
    signin(client)
    registered = target(client).json()
    response = client.post("/api/scans", json={"name": "Worker failure", "target_id": registered["id"],
                           "profile": "quick", "approved": True})
    result = wait(client, response.json()["id"])
    assert result["status"] == "failed"
    assert result["error"] == "Nmap executable unavailable."

