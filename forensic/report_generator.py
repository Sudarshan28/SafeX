"""Investigation report generator supporting PDF, CSV, and JSON exports."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


def generate_json_report(case_summary: dict[str, Any], investigator: str = "SafeX Analyst") -> str:
    """Serialize the investigation case summary to formatted JSON."""
    payload = {
        "report_title": "SafeX Digital Forensics & Tampering Investigation Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "investigator": investigator,
        "risk_assessment": case_summary.get("risk", {}),
        "statistics": case_summary.get("stats", {}),
        "integrity_summary": case_summary.get("integrity_summary", {}),
        "alerts": case_summary.get("alerts", []),
        "events": case_summary.get("events", []),
    }
    return json.dumps(payload, indent=2, default=str)


def generate_csv_report(events: list[dict[str, Any]]) -> str:
    """Export security events to CSV format."""
    output = io.StringIO()
    fieldnames = [
        "event_id",
        "timestamp",
        "event_type",
        "file_name",
        "file_path",
        "dest_path",
        "integrity_status",
        "sha256_before",
        "sha256_after",
        "username",
        "file_owner",
        "process_name",
        "process_pid",
        "attribution_confidence",
        "severity",
        "is_suspicious",
        "alert_reason",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for ev in events:
        writer.writerow(ev)
    return output.getvalue()


def generate_pdf_report(
    case_summary: dict[str, Any],
    investigator: str = "SafeX Analyst",
    output_path: str | Path | None = None,
) -> bytes:
    """Build a professional forensic investigation PDF report using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=1.5 * cm,
        leftMargin=1.5 * cm,
        topMargin=1.5 * cm,
        bottomMargin=1.5 * cm,
        title="SafeX Investigation Report",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "SafeXTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "SafeXSub",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "SafeXH2",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#0369A1"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "SafeXBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
    )

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    stats = case_summary.get("stats", {})
    risk = case_summary.get("risk", {})
    events = case_summary.get("events", [])
    alerts = case_summary.get("alerts", [])

    elements: list[Any] = [
        Paragraph("SafeX — Digital File Access & Tampering Investigation Report", title_style),
        Paragraph(
            f"Generated: {now_str} &nbsp;|&nbsp; Investigator: {investigator} &nbsp;|&nbsp; "
            f"Risk Level: <b>{risk.get('level', 'LOW')} ({risk.get('score', 0)}/100)</b>",
            subtitle_style,
        ),
        Paragraph("1. Executive Summary", h2_style),
        Paragraph(
            f"This report summarizes filesystem monitoring, SHA-256 cryptographic integrity "
            f"verification, and OS user/process attribution collected by SafeX. "
            f"Where authoritative kernel audit attribution was unavailable, SafeX explicitly "
            f"records <b>UNKNOWN</b> rather than fabricating attribution.",
            body_style,
        ),
        Spacer(1, 8),
    ]

    summary_data = [
        ["Metric", "Value", "Metric", "Value"],
        [
            "Total Events",
            str(stats.get("total_events", 0)),
            "Suspicious Events",
            str(stats.get("suspicious_events", 0)),
        ],
        [
            "Baselined Files",
            str(stats.get("baseline_count", 0)),
            "Open Alerts",
            str(stats.get("open_alerts", 0)),
        ],
        [
            "Process Attributed",
            str(stats.get("attributed_events", 0)),
            "Overall Risk Score",
            f"{risk.get('score', 0)}/100 ({risk.get('level', 'LOW')})",
        ],
    ]
    summary_table = Table(summary_data, colWidths=[4.2 * cm, 4.3 * cm, 4.2 * cm, 4.3 * cm])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    elements.append(summary_table)

    elements.append(Paragraph("2. Suspicious Activity Alerts", h2_style))
    if alerts:
        alert_rows = [["Timestamp", "Severity", "Rule", "File / Details"]]
        for al in alerts[:20]:
            alert_rows.append(
                [
                    str(al.get("timestamp", ""))[:19],
                    str(al.get("severity", "")),
                    str(al.get("rule_id", "")),
                    Paragraph(
                        f"<b>{al.get('title', '')}</b>: {al.get('description', '')}",
                        body_style,
                    ),
                ]
            )
        alert_table = Table(alert_rows, colWidths=[3.4 * cm, 2.2 * cm, 2.8 * cm, 8.6 * cm])
        alert_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#991B1B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        elements.append(alert_table)
    else:
        elements.append(Paragraph("No suspicious alerts recorded in this investigation window.", body_style))

    elements.append(Paragraph("3. Forensic Event Timeline (Most Recent 30)", h2_style))
    if events:
        ev_rows = [["Time (UTC)", "Event", "File", "Integrity", "User / Process", "Severity"]]
        for ev in events[:30]:
            proc_str = ev.get("process_name", "UNKNOWN")
            if ev.get("process_pid"):
                proc_str = f"{proc_str} ({ev['process_pid']})"
            user_proc = f"{ev.get('username', 'UNKNOWN')} / {proc_str}"
            ev_rows.append(
                [
                    str(ev.get("timestamp", ""))[:19],
                    str(ev.get("event_type", "")),
                    Paragraph(str(ev.get("file_name", "")), body_style),
                    str(ev.get("integrity_status", "")),
                    Paragraph(user_proc, body_style),
                    str(ev.get("severity", "")),
                ]
            )
        ev_table = Table(
            ev_rows,
            colWidths=[3.1 * cm, 2.0 * cm, 3.4 * cm, 2.3 * cm, 4.2 * cm, 2.0 * cm],
        )
        ev_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        elements.append(ev_table)
    else:
        elements.append(Paragraph("No filesystem events recorded yet.", body_style))

    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(pdf_bytes)

    return pdf_bytes
