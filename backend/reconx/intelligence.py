from collections import Counter, defaultdict
from datetime import datetime, timezone

from sqlalchemy import func, select

from .db import Finding, Host, Port, Scan, Service, Target

SEVERITIES = ["informational", "low", "medium", "high", "critical"]


def observations(db, owner_id, scan_id=None):
    query = (select(Host, Scan).join(Scan, Scan.id == Host.scan_id)
             .where(Scan.owner_id == owner_id, Scan.status == "completed"))
    if scan_id is not None:
        query = query.where(Scan.id == scan_id)
    rows = db.execute(query.order_by(Host.observed_at.desc(), Host.id.desc())).all()
    return rows


def decorate(db, hosts):
    ids = [host.id for host in hosts]
    ports = defaultdict(list)
    findings = defaultdict(list)
    for port, service in db.execute(select(Port, Service).outerjoin(Service).where(
            Port.host_id.in_(ids)).order_by(Port.number)):
        ports[port.host_id].append({**port.data(), "service": service.data() if service else None})
    for finding in db.scalars(select(Finding).where(Finding.host_id.in_(ids)).order_by(Finding.id)):
        findings[finding.host_id].append(finding.data())
    return ports, findings


def inventory(db, owner_id):
    grouped = defaultdict(list)
    for host, scan in observations(db, owner_id):
        grouped[host.ip].append((host, scan))
    latest = [(history[0][0], next((host for host, scan in history if scan.ports), None), history)
              for history in grouped.values()]
    ports, findings = decorate(db, [source for _, source, _ in latest if source])
    assets = []
    for host, source, history in latest:
        source_id = source.id if source else None
        risk = max((finding["severity"] for finding in findings[source_id]),
                   key=SEVERITIES.index, default="informational")
        probed = [port["service"] for port in ports[source_id]
                  if port["service"] and port["service"]["method"] == "probed"]
        assets.append({**host.data(), "first_seen": history[-1][0].observed_at,
                       "last_seen": host.observed_at, "risk": risk, "ports": ports[source_id],
                       "device_type": consistent_value(probed, "device_type"),
                       "os_type": consistent_value(probed, "os_type"),
                       "findings": findings[source_id], "port_scan_id": source.scan_id if source else None,
                       "history": [{"id": scan.id, "name": scan.name, "at": item.observed_at,
                                    "profile": scan.profile} for item, scan in history]})
    return assets


def consistent_value(services, key):
    values = {service[key] for service in services if service[key]}
    return next(iter(values)) if len(values) == 1 else None


def scan_hosts(db, scan):
    hosts = [host for host, _ in observations(db, scan.owner_id, scan.id)]
    ports, findings = decorate(db, hosts)
    return [{**host.data(), "ports": ports[host.id], "findings": findings[host.id]} for host in hosts]


def compare(db, current, baseline):
    old = {host["ip"]: host for host in scan_hosts(db, baseline)}
    new = {host["ip"]: host for host in scan_hosts(db, current)}
    changes = [{"kind": "Newly observed asset", "ip": ip, "detail": "Absent from baseline observations"}
               for ip in sorted(new.keys() - old.keys())]
    comparable = (set(current.ports.split(",")) & set(baseline.ports.split(","))) - {""}
    for ip in sorted(new.keys() & old.keys()):
        def listeners(host):
            return {port["number"]: port for port in host["ports"]
                    if port["state"] == "open" and str(port["number"]) in comparable}

        before, after = listeners(old[ip]), listeners(new[ip])
        for number in sorted(after.keys() - before.keys()):
            changes.append({"kind": "Newly observed listener", "ip": ip, "detail": f"{number}/tcp"})
        for number in sorted(before.keys() - after.keys()):
            changes.append({"kind": "Listener no longer observed", "ip": ip, "detail": f"{number}/tcp"})
        for number in sorted(before.keys() & after.keys()):
            old_service, new_service = before[number]["service"], after[number]["service"]
            if all(service and service["method"] == "probed" for service in (old_service, new_service)):
                keys = ("name", "product", "version")
                previous = " ".join(old_service[key] for key in keys if old_service[key])
                observed = " ".join(new_service[key] for key in keys if new_service[key])
                if previous != observed:
                    changes.append({"kind": "Service fingerprint changed", "ip": ip,
                                    "detail": f"{number}/tcp · {previous} → {observed}"})
    return changes


def dashboard(db, owner_id):
    assets = inventory(db, owner_id)
    targets = db.scalars(select(Target).where(Target.owner_id == owner_id).order_by(Target.id.desc())).all()
    target_addresses = {target.id: target.address for target in targets}
    scans = db.scalars(select(Scan).where(Scan.owner_id == owner_id).order_by(Scan.id.desc())).all()
    ports = [port for asset in assets for port in asset["ports"] if port["state"] == "open"]
    services = Counter(port["service"]["name"] for port in ports if port["service"] and port["service"]["name"])
    findings = Counter(finding["severity"] for asset in assets for finding in asset["findings"])
    first_seen = Counter(asset["first_seen"][:10] for asset in assets)
    scan_days = Counter(scan.created_at[:10] for scan in scans)
    latest_by_target = {}
    comparable_pairs = {}
    for scan in scans:
        if scan.status != "completed" or scan.profile == "dns":
            continue
        current = latest_by_target.setdefault(scan.target_id, scan)
        if (current.id != scan.id and current.profile == scan.profile
                and current.scope == scan.scope and current.ports == scan.ports):
            comparable_pairs.setdefault(current.id, (current, scan))
    pair = comparable_pairs[max(comparable_pairs)] if comparable_pairs else ()
    latest_ids = [scan.id for scan in latest_by_target.values()]
    active = db.scalar(select(func.count(func.distinct(Host.ip))).where(Host.scan_id.in_(latest_ids)))
    return {
        "assets": len(assets), "active": active, "ports": len(ports), "unique_services": len(services),
        "high_risk": findings["high"] + findings["critical"], "completed": sum(s.status == "completed" for s in scans),
        "running": sum(s.status == "running" for s in scans), "new_assets": first_seen[datetime.now(timezone.utc).date().isoformat()],
        "targets": [target.data("owner_id", "scope_id") for target in targets[:5]],
        "recent_scans": [{**scan.data("owner_id"), "target": target_addresses[scan.target_id]} for scan in scans[:6]],
        "discovery": series(sorted(first_seen.items())[-30:]), "activity": series(sorted(scan_days.items())[-30:]),
        "services": series(services.most_common(10)),
        "port_distribution": series(Counter(str(port["number"]) for port in ports).most_common(10)),
        "severity": series([(name, findings[name]) for name in SEVERITIES]),
        "changes": compare(db, *pair) if pair else [],
        "comparison": [scan.id for scan in pair],
    }


def series(items):
    return [{"name": name, "count": count} for name, count in items]

