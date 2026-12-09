"""Security Analytics Report Exporter (CSV and PDF via ReportLab)."""

import csv
import io
from datetime import datetime, timezone
from typing import List
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from app.models.entities import SecurityAlert


def export_alerts_csv(alerts: List[SecurityAlert]) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Alert Code",
        "Detected At (UTC)",
        "Severity",
        "Status",
        "Threat Category",
        "Title",
        "Source IP",
        "Destination IP",
        "Destination Port",
        "Detection Method",
        "Confidence",
        "MITRE ATT&CK",
    ])
    for a in alerts:
        writer.writerow([
            a.alert_code,
            a.detected_at.isoformat() if a.detected_at else "",
            a.severity,
            a.status,
            a.threat_category,
            a.title,
            a.src_ip,
            a.dst_ip,
            a.dst_port or "",
            a.detection_method,
            f"{a.confidence_score:.2f}",
            f"{a.mitre_tactic or ''} ({a.mitre_technique or ''})",
        ])
    return output.getvalue()


def export_alerts_pdf(alerts: List[SecurityAlert]) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=LETTER, title="AegisSentinel Security Posture Report")
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("AegisSentinel — Executive Security & Threat Detection Report", styles["Title"]))
    elements.append(Paragraph(
        f"Generated UTC: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} | Total Alerts Included: {len(alerts)}",
        styles["Normal"],
    ))
    elements.append(Spacer(1, 14))

    table_data = [["Code", "Severity", "Category", "Source -> Dest", "Conf.", "Status"]]
    for a in alerts[:100]:
        table_data.append([
            a.alert_code,
            a.severity,
            a.threat_category[:24],
            f"{a.src_ip} -> {a.dst_ip}:{a.dst_port or '*'}",
            f"{int(a.confidence_score * 100)}%",
            a.status,
        ])

    tbl = Table(table_data, repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    elements.append(tbl)
    doc.build(elements)
    return buffer.getvalue()
