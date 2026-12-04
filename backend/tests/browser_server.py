"""Isolated API for Playwright. Only this test entry point substitutes scanner output."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn
from alembic import command
from alembic.config import Config


if __name__ == "__main__":
    with TemporaryDirectory(prefix="reconx-browser-", ignore_cleanup_errors=True) as root:
        os.environ["RECONX_DATABASE_URL"] = f"sqlite:///{(Path(root) / 'browser.sqlite').as_posix()}"
        os.environ["RECONX_SCOPES"] = "127.0.0.1/32"
        os.environ["RECONX_USERNAME"] = "browser-operator"
        os.environ["RECONX_PASSWORD"] = os.environ["RECONX_E2E_PASSWORD"]
        os.environ["RECONX_SECURE_COOKIE"] = "0"
        os.environ["RECONX_MAIL_MODE"] = "local"
        os.environ["RECONX_MAIL_DIR"] = str(Path(root) / "outbox")
        os.environ["RECONX_PUBLIC_URL"] = "http://127.0.0.1:15173"
        backend = Path(__file__).resolve().parents[1]
        command.upgrade(Config(str(backend / "alembic.ini")), "head")

        from reconx import auth, scanner
        from reconx.app import app
        from reconx.db import engine

        auth.setup()
        payload = Path(__file__).with_name("nmap_loopback.xml").read_bytes()

        def mock_nmap(destinations, cancel, ports=None, identify=False):
            scanner.check_cancel(cancel)
            hosts = scanner.parse_xml(payload, destinations)
            if ports is None:
                hosts[0].ports.clear()
            return hosts

        scanner.nmap = mock_nmap
        try:
            uvicorn.run(app, host="127.0.0.1", port=18080, access_log=False)
        finally:
            engine.dispose()

