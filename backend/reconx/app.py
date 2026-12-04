import os
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import func, select

from . import auth
from .accounts import Db, Owner, router as accounts_router
from .db import DnsRecord, Report, Scan, ScanEvent, Scope, Target, now
from .intelligence import compare, dashboard, inventory, scan_hosts
from .policy import COMMON_PORTS, DEEP_PORTS, configured_scopes, network_for, normalize_target, port_selection, resolve_scope
from .reporting import REPORTS, pdf
from .scanner import MAX_QUEUE, worker
from .security_policy import effective_scopes, settings as security_settings

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TargetInput(Input):
    name: Name
    address: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)]
    description: str = Field(default="", max_length=1000)
    environment: Literal["Lab", "Development", "Staging", "Production"] = "Lab"
    authorization: Annotated[str, StringConstraints(strip_whitespace=True, min_length=8, max_length=500)]
    approved: Literal[True]


class ScanInput(Input):
    target_id: int = Field(gt=0)
    name: Name
    profile: Literal["quick", "standard", "deep", "dns"]
    ports: str = Field(default="", max_length=1600)
    identify: bool = False
    dns: bool = False
    approved: Literal[True]


class ReportInput(Input):
    scan_id: int = Field(gt=0)
    baseline_id: int | None = Field(default=None, gt=0)
    kind: Literal["executive", "discovery", "inventory", "surface", "technical", "comparison"]


@asynccontextmanager
async def lifespan(_):
    configured_scopes()
    worker.start()
    try:
        yield
    finally:
        worker.shutdown()


app = FastAPI(title="BakarCipher ReconX", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(accounts_router)


@app.exception_handler(RequestValidationError)
async def safe_validation_errors(_request, error):
    issues = [{key: item[key] for key in ("loc", "msg", "type")} for item in error.errors()]
    return JSONResponse({"detail": issues}, status_code=422)


@app.middleware("http")
async def secure_api(request, call_next):
    path = request.url.path
    if path.startswith("/api/") and request.method not in {"GET", "HEAD", "OPTIONS"}:
        if (request.headers.get("x-reconx-request") != "1"
                or request.headers.get("sec-fetch-site") == "cross-site"):
            return JSONResponse({"detail": "Missing request protection header."}, status_code=403)
        raw_length = request.headers.get("content-length")
        if request.method == "POST" and (raw_length is None or not raw_length.isdecimal() or len(raw_length) > 8
                                         or int(raw_length) > 8192):
            return JSONResponse({"detail": "Request body exceeds the accepted limit."}, status_code=413)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def owned(db, model, id, user):
    item = db.get(model, id)
    if item is None or item.owner_id != user.id:
        raise HTTPException(404, "Workspace record not found.")
    return item


def validated(function, *args):
    try:
        return function(*args)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/settings")
def settings(user: Owner, db: Db):
    from shutil import which

    return {"username": user.username, "allowed": [str(net) for net in effective_scopes(security_settings(db))],
            "nmap": bool(which(os.getenv("RECONX_NMAP", "nmap"))), "workers": 1, "max_queue": MAX_QUEUE}


def target_view(db, target):
    scope = db.get(Scope, target.scope_id)
    return {**target.data("owner_id", "scope_id"), "restrictions": scope.networks,
            "authorization": scope.authorization}


@app.get("/api/targets")
def targets(db: Db, user: Owner):
    return [target_view(db, target) for target in db.scalars(
        select(Target).where(Target.owner_id == user.id).order_by(Target.id.desc()))]


@app.post("/api/targets", status_code=201)
def add_target(form: TargetInput, db: Db, user: Owner):
    address = validated(normalize_target, form.address)
    destinations = validated(resolve_scope, address, None, effective_scopes(security_settings(db)))
    restrictions = [str(network_for(destination)) for destination in destinations]
    scope = Scope(owner_id=user.id, authorization=form.authorization, networks=restrictions)
    db.add(scope)
    db.flush()
    target = Target(owner_id=user.id, scope_id=scope.id, name=form.name, address=address,
                    description=form.description, environment=form.environment)
    db.add(target)
    db.flush()
    auth.audit(db, user.id, "target_registered", target.id)
    db.commit()
    return target_view(db, target)


@app.get("/api/scans")
def scans(db: Db, user: Owner):
    return [{**scan.data("owner_id"), "target": name} for scan, name in db.execute(
        select(Scan, Target.address).join(Target).where(Scan.owner_id == user.id).order_by(Scan.id.desc()))]


def enforce_scan_access(user, policy):
    if not auth.scan_eligible(user):
        raise HTTPException(403, "Verify your email before launching a scan.")
    if not policy.scanning_enabled:
        raise HTTPException(403, "Network scanning is disabled by the administrator.")


@app.post("/api/scans", status_code=201)
def enqueue(form: ScanInput, db: Db, user: Owner):
    target = owned(db, Target, form.target_id, user)
    ports = ""
    if form.profile in {"standard", "deep"}:
        ports = validated(port_selection, form.ports or (DEEP_PORTS if form.profile == "deep" else COMMON_PORTS))
    elif form.ports or form.identify:
        raise HTTPException(422, "This profile does not support TCP port options.")
    # DNS lookup runs before the worker lock so it cannot delay cancellation.
    policy = security_settings(db)
    enforce_scan_access(user, policy)
    scope = db.get(Scope, target.scope_id)
    approved = effective_scopes(policy)
    validated(resolve_scope, target.address, scope.networks, approved)
    with worker.lock:
        db.expire_all()
        policy = security_settings(db)
        enforce_scan_access(user, policy)
        if approved != effective_scopes(policy):
            raise HTTPException(409, "Approved scopes changed. Review the target and try again.")
        since = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec="milliseconds")
        recent = db.scalar(select(func.count()).select_from(Scan).where(
            Scan.owner_id == user.id, Scan.created_at >= since))
        if recent >= policy.scans_per_minute:
            raise HTTPException(429, "Scan rate limit reached. Try again in a minute.")
        queued = db.scalar(select(func.count()).select_from(Scan).where(Scan.status == "queued"))
        if queued >= MAX_QUEUE:
            raise HTTPException(429, "The scan queue is full. Try again once a scan finishes.")
        scan = Scan(owner_id=user.id, target_id=form.target_id, name=form.name, profile=form.profile,
                    ports=ports, identify=form.identify or form.profile == "deep", dns=form.dns or form.profile == "dns")
        db.add(scan)
        db.flush()
        db.add(ScanEvent(scan_id=scan.id, message="Scan queued by an authorized workspace operator."))
        auth.audit(db, user.id, "scan_queued", scan.id)
        db.commit()
        worker.wake.set()
        return scan.data("owner_id")


@app.get("/api/scans/{id}")
def scan_details(id: int, db: Db, user: Owner):
    scan = owned(db, Scan, id, user)
    target = db.get(Target, scan.target_id)
    events = db.scalars(select(ScanEvent).where(ScanEvent.scan_id == id).order_by(ScanEvent.id))
    hosts = scan_hosts(db, scan) if scan.status == "completed" else []
    records = db.scalars(select(DnsRecord).where(DnsRecord.scan_id == id).order_by(DnsRecord.id))
    return {**scan.data("owner_id"), "target": target.address, "events": [event.data() for event in events],
            "hosts": hosts, "dns_records": [record.data() for record in records]}


@app.post("/api/scans/{id}/cancel")
def cancel(id: int, db: Db, user: Owner):
    with worker.lock:
        scan = owned(db, Scan, id, user)
        if scan.status == "queued":
            scan.status = "cancelled"
            scan.finished_at = now()
            db.add(ScanEvent(scan_id=id, message="Cancelled before execution."))
        elif scan.status == "running" and worker.active and worker.active[0] == id:
            worker.active[1].set()
        else:
            raise HTTPException(409, "This scan is no longer active.")
        auth.audit(db, user.id, "scan_cancel_requested", id)
        db.commit()
    return {"ok": True}


@app.get("/api/assets")
def assets(db: Db, user: Owner):
    return inventory(db, user.id)


@app.get("/api/dashboard")
def overview(db: Db, user: Owner):
    return dashboard(db, user.id)


@app.get("/api/dns")
def dns(db: Db, user: Owner):
    return [{**record.data(), "scan_name": name} for record, name in db.execute(
        select(DnsRecord, Scan.name).join(Scan).where(Scan.owner_id == user.id).order_by(DnsRecord.id.desc()))]


def comparison(db, user, scan, baseline_id):
    baseline = owned(db, Scan, baseline_id, user)
    if (baseline.id >= scan.id or baseline.status != "completed" or scan.status != "completed"
            or scan.target_id != baseline.target_id or scan.scope != baseline.scope
            or "dns" in {scan.profile, baseline.profile}):
        raise HTTPException(422, "Choose an earlier completed network scan with the same target and pinned scope.")
    return baseline


@app.get("/api/scans/{id}/compare/{baseline_id}")
def scan_comparison(id: int, baseline_id: int, db: Db, user: Owner):
    scan = owned(db, Scan, id, user)
    return compare(db, scan, comparison(db, user, scan, baseline_id))


@app.get("/api/reports")
def reports(db: Db, user: Owner):
    return [{**item.data("owner_id"), "title": REPORTS[item.kind]} for item in db.scalars(
        select(Report).where(Report.owner_id == user.id).order_by(Report.id.desc()))]


@app.post("/api/reports", status_code=201)
def add_report(form: ReportInput, db: Db, user: Owner):
    scan = owned(db, Scan, form.scan_id, user)
    if scan.status != "completed":
        raise HTTPException(422, "Reports require a completed scan.")
    if form.kind == "comparison":
        if not form.baseline_id:
            raise HTTPException(422, "Select a comparison baseline.")
        comparison(db, user, scan, form.baseline_id)
    elif form.baseline_id:
        raise HTTPException(422, "Select a baseline for comparison reports only.")
    report = Report(owner_id=user.id, scan_id=scan.id, kind=form.kind, baseline_id=form.baseline_id)
    db.add(report)
    db.flush()
    auth.audit(db, user.id, "report_created", report.id)
    db.commit()
    return {**report.data("owner_id"), "title": REPORTS[report.kind]}


@app.get("/api/reports/{id}/pdf")
def download_report(id: int, db: Db, user: Owner):
    report = owned(db, Report, id, user)
    scan = owned(db, Scan, report.scan_id, user)
    baseline = owned(db, Scan, report.baseline_id, user) if report.baseline_id else None
    payload = pdf(db, report, scan, baseline)
    auth.audit(db, user.id, "report_downloaded", id)
    db.commit()
    return Response(payload, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="reconx-{report.kind}-{id}.pdf"'})


DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if (DIST / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404)
        if path == "reconx.svg":
            return FileResponse(DIST / path, media_type="image/svg+xml")
        return FileResponse(DIST / "index.html")

