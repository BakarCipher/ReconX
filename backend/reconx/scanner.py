import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event, RLock, Thread

import dns.exception
import dns.reversename
from defusedxml import ElementTree
from sqlalchemy import select, update

from .auth import scan_eligible
from .db import DnsRecord, Finding, Host, Port, Scan, ScanEvent, Scope, Service, Session, Target, User, now
from .policy import network_for, port_selection, resolve_scope, resolver
from .security_policy import effective_scopes, settings

MAX_QUEUE = 8
MAX_XML = 16 * 1024 * 1024
NMAP_TIMEOUT = 240
MANAGEMENT = {22, 135, 139, 445, 3389, 5900, 5985, 5986, 6443, 2375}
DATA = {1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017}
LEGACY = {"ftp", "telnet", "rexec", "rlogin", "rsh"}


class Cancelled(Exception):
    pass


@dataclass
class Observation:
    ip: str
    status: str
    reason: str | None = None
    hostname: str | None = None
    mac: str | None = None
    vendor: str | None = None
    ports: list = field(default_factory=list)


def parse_xml(payload, destinations):
    networks = [network_for(value) for value in destinations]
    root = ElementTree.fromstring(payload)
    finished = root.find("runstats/finished")
    if root.tag != "nmaprun" or finished is None or finished.get("exit") != "success":
        raise ValueError("Nmap did not return a completed scan.")
    observations = []
    for node in root.findall("host"):
        address = node.find("address[@addrtype='ipv4']")
        status = node.find("status")
        if address is None or status is None:
            continue
        ip = address.get("addr", "")
        network = network_for(ip)
        if network is None or network.prefixlen != 32 or not any(network.subnet_of(net) for net in networks):
            raise ValueError("Nmap returned a host outside the pinned scope.")
        mac = node.find("address[@addrtype='mac']")
        hostname = node.find("hostnames/hostname")
        item = Observation(ip, status.get("state", "unknown"), status.get("reason"),
                           hostname.get("name") if hostname is not None else None,
                           mac.get("addr") if mac is not None else None,
                           mac.get("vendor") if mac is not None else None)
        for port in node.findall("ports/port"):
            state = port.find("state")
            service = port.find("service")
            if state is None or port.get("protocol") != "tcp":
                continue
            confidence = service.get("conf", "") if service is not None else ""
            item.ports.append({
                "number": int(port.attrib["portid"]), "protocol": "tcp", "state": state.attrib["state"],
                "reason": state.get("reason"),
                "service": ({"name": service.get("name"), "product": service.get("product"),
                             "version": service.get("version"), "method": service.get("method"),
                             "confidence": int(confidence) if confidence.isdecimal() else None,
                             "os_type": service.get("ostype"), "device_type": service.get("devicetype")}
                            if service is not None else None),
            })
        observations.append(item)
    return observations


def check_cancel(cancel):
    if cancel.is_set():
        raise Cancelled


def nmap(destinations, cancel, ports=None, identify=False):
    executable = shutil.which(os.environ.get("RECONX_NMAP", "nmap"))
    if not executable:
        raise ValueError("Nmap executable unavailable. Install Nmap or set RECONX_NMAP.")
    args = [executable, "-n", "--unprivileged", "--max-retries", "2",
            "--max-rate", "100", "--host-timeout", "90s"]
    if ports is None:
        args.extend(["-sn", "-PS22,80,443,445,3389"])
    else:
        args.extend(["-sT", "-Pn", "-p", port_selection(ports)])
        if identify:
            args.extend(["-sV", "--version-light"])
    check_cancel(cancel)
    with tempfile.TemporaryDirectory(prefix="reconx-") as directory:
        artifact = Path(directory) / "nmap.xml"
        args.extend(["-oX", str(artifact), *destinations])
        with subprocess.Popen(args, shell=False, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            deadline = time.monotonic() + NMAP_TIMEOUT
            try:
                while process.poll() is None:
                    cancel.wait(0.2)
                    check_cancel(cancel)
                    if time.monotonic() >= deadline:
                        raise ValueError("Nmap exceeded its four-minute execution limit.")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
            if process.returncode or not artifact.is_file():
                raise ValueError(f"Nmap exited with code {process.returncode}. Check Nmap and its platform setup.")
        if artifact.stat().st_size > MAX_XML:
            raise ValueError("Nmap XML exceeded the result size limit.")
        return parse_xml(artifact.read_bytes(), destinations)


def dns_records(address, ips, cancel, log):
    lookups = []
    if network_for(address) is None:
        lookups.extend((address, kind) for kind in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"))
    lookups.extend((dns.reversename.from_address(ip).to_text(), "PTR") for ip in ips[:32])
    if len(ips) > 32:
        log("Reverse DNS is limited to the first 32 eligible addresses.")
    if not lookups:
        log("No eligible hostnames or observed addresses for DNS queries.")
        return []
    client = resolver()
    records = []
    failures = 0
    for query, kind in lookups:
        check_cancel(cancel)
        try:
            answer = client.resolve(query, kind, search=False)
            records.extend({"query": query, "kind": kind, "value": record.to_text(), "ttl": answer.rrset.ttl}
                           for record in answer)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.DNSException:
            failures += 1
    if failures:
        log(f"{failures} DNS queries timed out or returned resolver errors.")
        if failures == len(lookups):
            raise ValueError("DNS resolution failed for every query.")
    return records


def classify(port, service):
    label = service["name"] if service and service["name"] else "unidentified service"
    fingerprint = service and service["method"] == "probed"
    evidence = f"{port['number']}/tcp open ({port['reason'] or 'observed'}); {label}"
    if fingerprint and label in LEGACY:
        return dict(title="Legacy service detected", severity="medium", category="potential_concern",
                    evidence=evidence, explanation="Nmap identified a protocol that may transmit data in clear text.",
                    mitigation="Verify how clients connect. Disable clear-text access and migrate to an encrypted protocol.")
    if port["number"] in MANAGEMENT | DATA:
        return dict(title="Management or data port reachable", severity="low", category="observed_exposure",
                    evidence=evidence, explanation="This open port is commonly associated with administration or data access.",
                    mitigation="Verify the listener and restrict access to approved clients.")
    return dict(title="TCP listener observed", severity="informational", category="observed_exposure",
                evidence=evidence, explanation="The TCP connection succeeded from this scanner.",
                mitigation="Confirm the listener is expected and document its allowed clients.")


class Worker:
    def __init__(self):
        self.lock = RLock()
        self.wake = Event()
        self.stop = Event()
        self.active = None
        self.thread = None

    def start(self):
        self.stop.clear()
        with Session.begin() as db:
            interrupted = db.scalars(select(Scan).where(Scan.status == "running")).all()
            for scan in interrupted:
                scan.status = "failed"
                scan.error = "The worker stopped before completion."
                scan.finished_at = now()
                db.add(ScanEvent(scan_id=scan.id, message=scan.error))
        self.thread = Thread(target=self.loop, daemon=True, name="reconx-scans")
        self.thread.start()

    def shutdown(self):
        self.stop.set()
        with self.lock:
            if self.active:
                self.active[1].set()
        self.wake.set()
        if self.thread:
            self.thread.join()

    def loop(self):
        while not self.stop.is_set():
            self.wake.clear()
            with self.lock, Session.begin() as db:
                if self.stop.is_set():
                    return
                scan = db.scalar(select(Scan).where(Scan.status == "queued").order_by(Scan.id).limit(1))
                if scan:
                    scan.status = "running"
                    scan.started_at = now()
                    db.add(ScanEvent(scan_id=scan.id, message="Worker claimed scan. Revalidating authorized scope."))
                    self.active = scan.id, Event()
            if not scan:
                self.wake.wait(1)
                continue
            cancel = self.active[1]
            try:
                self.run(scan, cancel)
            except Cancelled:
                self.finish(scan.id, "cancelled", "Scan cancelled.")
            except ValueError as error:
                self.finish(scan.id, "failed", str(error), error=True)
            except Exception:
                import logging

                logging.exception("Scan worker error (scan %s)", scan.id)
                self.finish(scan.id, "failed", "Scan processing failed. See the server logs.", error=True)
            finally:
                with self.lock:
                    self.active = None

    @staticmethod
    def log(scan_id, message):
        with Session.begin() as db:
            db.add(ScanEvent(scan_id=scan_id, message=message))

    def finish(self, scan_id, status, message, error=False):
        with self.lock, Session.begin() as db:
            if self.active and self.active[1].is_set():
                status, message, error = "cancelled", "Scan cancelled.", False
            db.execute(update(Scan).where(Scan.id == scan_id).values(
                status=status, finished_at=now(), error=message if error else None))
            db.add(ScanEvent(scan_id=scan_id, message=message))

    def run(self, scan, cancel):
        def log(message):
            self.log(scan.id, message)

        with Session() as db:
            target = db.get(Target, scan.target_id)
            restrictions = db.get(Scope, target.scope_id).networks
            policy = settings(db)
            if not scan_eligible(db.get(User, scan.owner_id)) or not policy.scanning_enabled:
                raise ValueError("The operator or security policy no longer permits scanning.")
            approved = effective_scopes(policy)
        destinations = resolve_scope(target.address, restrictions, approved)
        with Session.begin() as db:
            db.get(Scan, scan.id).scope = destinations
        check_cancel(cancel)
        log(f"Pinned {len(destinations)} authorized destination entries.")
        observations = {}
        if scan.profile != "dns":
            log("Running Nmap TCP host discovery. Firewalls may suppress responses.")
            observations = {host.ip: host for host in nmap(destinations, cancel) if host.status == "up"}
            log(f"Discovery observed {len(observations)} active hosts.")
            if scan.ports and observations:
                log("Running bounded TCP connect scan on discovered hosts.")
                for host in nmap(list(observations), cancel, scan.ports, scan.identify):
                    observations[host.ip].ports = host.ports
                count = sum(port["state"] == "open" for host in observations.values() for port in host.ports)
                log(f"TCP scan observed {count} open ports.")
        ips = list(observations)
        if scan.profile == "dns":
            ips = [str(ip) for value in destinations for ip in network_for(value).hosts()]
        records = dns_records(target.address, ips, cancel, log) if scan.dns else []
        if scan.dns:
            log(f"Collected {len(records)} DNS records.")
        with self.lock, Session.begin() as db:
            check_cancel(cancel)
            for item in observations.values():
                hostname = target.address if network_for(target.address) is None else item.hostname
                host = Host(scan_id=scan.id, ip=item.ip, hostname=hostname, mac=item.mac, vendor=item.vendor,
                            status=item.status, reason=item.reason)
                db.add(host)
                db.flush()
                for data in item.ports:
                    service = data["service"]
                    port = Port(host_id=host.id, **{key: value for key, value in data.items() if key != "service"})
                    db.add(port)
                    db.flush()
                    if service:
                        db.add(Service(port_id=port.id, **service))
                    if port.state == "open":
                        db.add(Finding(host_id=host.id, port_id=port.id, **classify(data, service)))
            db.add_all(DnsRecord(scan_id=scan.id, **record) for record in records)
            db.execute(update(Scan).where(Scan.id == scan.id).values(status="completed", finished_at=now()))
            db.add(ScanEvent(scan_id=scan.id, message="Scan completed. Observations saved."))


worker = Worker()

