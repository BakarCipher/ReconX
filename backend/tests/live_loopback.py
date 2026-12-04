"""Opt-in live Nmap smoke test. It creates and probes a loopback HTTP listener only."""
import os
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient


class LabHandler(BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ReconX local smoke test\n")

    def log_message(self, *_):
        pass


def run(database):
    os.environ["RECONX_DATABASE_URL"] = f"sqlite:///{database.as_posix()}"
    os.environ["RECONX_SCOPES"] = "127.0.0.1/32"
    os.environ["RECONX_USERNAME"] = "loopback-smoke"
    os.environ["RECONX_PASSWORD"] = secrets.token_urlsafe(24) + "aZ7!"
    os.environ["RECONX_SECURE_COOKIE"] = "0"
    command.upgrade(Config(str(Path(__file__).resolve().parents[1] / "alembic.ini")), "head")

    from reconx import auth
    from reconx.app import app
    from reconx.db import engine

    auth.setup()
    with ThreadingHTTPServer(("127.0.0.1", 0), LabHandler) as server:
        port = server.server_port
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with TestClient(app, headers={"x-reconx-request": "1"}) as client:
                login = client.post("/api/login", json={"username": "loopback-smoke",
                                    "password": os.environ.pop("RECONX_PASSWORD")})
                login.raise_for_status()
                target = client.post("/api/targets", json={"name": "Local HTTP lab", "address": "127.0.0.1",
                                     "authorization": "Loopback listener created by the smoke test", "approved": True})
                target.raise_for_status()
                scan = client.post("/api/scans", json={"target_id": target.json()["id"], "name": "Live loopback assessment",
                                   "profile": "standard", "ports": str(port), "identify": True, "approved": True})
                scan.raise_for_status()
                scan_id = scan.json()["id"]
                deadline = time.monotonic() + 100
                while time.monotonic() < deadline:
                    details = client.get(f"/api/scans/{scan_id}").json()
                    if details["status"] not in {"queued", "running"}:
                        break
                    time.sleep(.25)
                assert details["status"] == "completed", details
                host, = details["hosts"]
                listener = next(item for item in host["ports"] if item["number"] == port)
                assert host["ip"] == "127.0.0.1" and listener["state"] == "open", host
                service = listener["service"] or {}
                assert service.get("name", "").startswith("http") and service.get("method") == "probed", listener
                report = client.post("/api/reports", json={"scan_id": scan_id, "kind": "technical"})
                report.raise_for_status()
                result = client.get(f"/api/reports/{report.json()['id']}/pdf")
                result.raise_for_status()
                assert result.content.startswith(b"%PDF-")
                if output := os.environ.get("RECONX_SMOKE_PDF"):
                    Path(output).write_bytes(result.content)
                print(f"Nmap observed {host['ip']}:{port}/tcp open and identified {service['name']} by probe.")
                print(f"Generated a {len(result.content):,}-byte technical PDF from the stored observation.")
        finally:
            server.shutdown()
            thread.join()
            engine.dispose()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="reconx-live-") as temporary:
        run(Path(temporary) / "smoke.sqlite")

