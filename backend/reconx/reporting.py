from collections import Counter
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, TableStyle
from sqlalchemy import select

from .db import DnsRecord, Target
from .intelligence import compare, scan_hosts

REPORTS = {
    "executive": "Executive Summary",
    "discovery": "Network Discovery Report",
    "inventory": "Port & Service Inventory",
    "surface": "Attack Surface Assessment",
    "technical": "Detailed Technical Findings",
    "comparison": "Scan Comparison Report",
}
NAVY = colors.HexColor("#0D1729")
BLUE = colors.HexColor("#1953AF")
MUTED = colors.HexColor("#496078")


def pdf(db, report, scan, baseline=None):
    hosts = scan_hosts(db, scan)
    target = db.get(Target, scan.target_id)
    records = db.scalars(select(DnsRecord).where(DnsRecord.scan_id == scan.id).order_by(DnsRecord.id)).all()
    findings = [(host, finding) for host in hosts for finding in host["findings"]]
    listeners = [(host, port) for host in hosts for port in host["ports"] if port["state"] == "open"]
    severity = Counter(finding["severity"] for _, finding in findings)
    stream = BytesIO()
    title = REPORTS[report.kind]
    document = SimpleDocTemplate(stream, title=title, author="BakarCipher ReconX",
                                 leftMargin=55, rightMargin=55, topMargin=58, bottomMargin=56)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Cover", fontName="Helvetica-Bold", fontSize=38, leading=43, textColor=NAVY))
    styles.add(ParagraphStyle(name="Label", fontName="Helvetica-Bold", fontSize=10, leading=16, textColor=BLUE))
    styles.add(ParagraphStyle(name="Cell", alignment=TA_LEFT, fontSize=8, leading=11, textColor=NAVY))
    styles.add(ParagraphStyle(name="HeadCell", parent=styles["Cell"], fontName="Helvetica-Bold", textColor=colors.white))
    styles["BodyText"].textColor = MUTED
    styles["BodyText"].leading = 15
    styles["Heading1"].textColor = NAVY
    story = []

    def para(value, style="BodyText"):
        return Paragraph(escape(str(value)), styles[style])

    def add(value, style="BodyText"):
        story.append(para(value, style))

    def timestamp(value):
        return datetime.fromisoformat(value).strftime("%d %b %Y, %H:%M UTC")

    def section(label):
        story.append(Spacer(1, 0.13 * inch))
        add(label, "Heading1")

    def table(headers, rows, widths):
        if not rows:
            add("No observations available for this section.")
            return
        data = [[para(header, "HeadCell") for header in headers]]
        data.extend([para(value if value is not None else "–", "Cell") for value in row] for row in rows)
        story.append(LongTable(data, colWidths=widths, repeatRows=1, splitInRow=1, hAlign="LEFT", style=TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F1F5FA"), colors.white]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ])))

    story.append(Spacer(1, 1.15 * inch))
    add("BAKARCIPHER  /  RECONX", "Label")
    story.append(Spacer(1, 0.24 * inch))
    add(title, "Cover")
    story.append(Spacer(1, 0.4 * inch))
    add("AUTHORIZED NETWORK ASSESSMENT", "Label")
    add(f"{target.name} · {target.address}")
    add(f"Assessment completed {timestamp(scan.finished_at)}")
    add(f"Scan RX-{scan.id:04d} · {scan.profile.title()}")
    add("Discover. Analyze. Map. Secure.")
    story.append(PageBreak())
    section("Executive summary")
    add(f"The scanner observed {len(hosts)} responding IPv4 hosts, {len(listeners)} open TCP listeners, "
        f"{len(findings)} exposure or potential concern records, and {len(records)} DNS records.")
    section("Assessment scope")
    add(f"Registered target: {target.name} ({target.address})")
    add(f"Pinned IPv4 destinations: {', '.join(scan.scope or []) or 'Unavailable'}")
    section("Risk distribution")
    table(["Informational", "Low", "Medium", "High", "Critical"],
          [[severity[name] for name in ("informational", "low", "medium", "high", "critical")]], [95] * 5)
    if report.kind in {"discovery", "technical", "inventory"}:
        section("Observed assets")
        table(["IPv4", "Hostname", "Status", "Discovery reason", "MAC / vendor"],
              [(h["ip"], h["hostname"], h["status"], h["reason"],
                " · ".join(value for value in (h["mac"], h["vendor"]) if value)) for h in hosts],
              [85, 104, 48, 100, 138])
    if report.kind in {"inventory", "technical", "surface"}:
        section("Port and service observations")
        table(["IPv4", "Listener", "Service", "Product / version", "Identification"], [
            (host["ip"], f"{port['number']}/tcp", (port["service"] or {}).get("name"),
             " ".join((port["service"] or {}).get(key) or "" for key in ("product", "version")).strip(),
             (port["service"] or {}).get("method"))
            for host, port in listeners], [85, 63, 79, 155, 93])
    if scan.dns and report.kind in {"discovery", "technical"}:
        section("DNS observations")
        table(["Query", "Type", "Answer", "TTL"], [
            (record.query, record.kind, record.value, f"{record.ttl}s") for record in records], [140, 45, 238, 52])
    if report.kind in {"technical", "surface", "executive"}:
        section("Findings and recommendations")
        selected = findings if report.kind != "executive" else sorted(
            findings, key=lambda pair: ["informational", "low", "medium", "high", "critical"].index(
                pair[1]["severity"]), reverse=True)[:8]
        table(["Asset", "Severity", "Evidence and interpretation", "Recommended action"], [
            (host["ip"], item["severity"], f"{item['evidence']}. {item['explanation']}", item["mitigation"])
            for host, item in selected], [78, 65, 165, 167])
    if baseline:
        section("Observed changes")
        add(f"Baseline RX-{baseline.id:04d} · {timestamp(baseline.finished_at)}")
        table(["Change", "IPv4", "Observation"], [
            (item["kind"], item["ip"], item["detail"]) for item in compare(db, scan, baseline)], [140, 90, 245])
    section("Methodology and limitations")
    add("ReconX validates authorized IPv4 scope before using Nmap TCP host discovery and bounded connect "
        "scanning. Optional version probes and DNS lookups run according to the selected profile.")
    add("Firewalls can suppress responses. An open listener indicates reachability from the scanner. "
        "Port-based service names are estimates. Confirm potential concerns through a separate assessment.")
    add("Comparisons use observations from both scans and shared TCP coverage. A missing observation may reflect "
        "filtering or timeout and requires verification.")

    def page(canvas, doc):
        canvas.setFillColor(BLUE)
        canvas.rect(55, 49, doc.width, 1, fill=1, stroke=0)
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 8)
        canvas.drawString(55, 34, "BAKARCIPHER RECONX  /  AUTHORIZED ASSESSMENT")
        canvas.drawRightString(55 + doc.width, 34, f"{doc.page:02}")

    document.build(story, onFirstPage=page, onLaterPages=page)
    return stream.getvalue()

