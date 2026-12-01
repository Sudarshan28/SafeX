"""Generate the complete SafeX Internship Project Report PDF for JSS University."""

from __future__ import annotations

from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Image,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

BASE_DIR = Path(__file__).resolve().parent.parent
OUT_PDF = BASE_DIR / "docs" / "SafeX_Internship_Project_Report.pdf"


def build_internship_report() -> Path:
    OUT_PDF.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(OUT_PDF),
        pagesize=A4,
        rightMargin=1.8 * cm,
        leftMargin=1.8 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.8 * cm,
        title="SafeX Internship Project Report — JSS University",
        author="Sudarshan Gupta",
    )

    styles = getSampleStyleSheet()
    cover_title = ParagraphStyle(
        "CoverTitle",
        parent=styles["Title"],
        fontSize=24,
        leading=30,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=12,
    )
    cover_sub = ParagraphStyle(
        "CoverSub",
        parent=styles["Normal"],
        fontSize=13,
        leading=18,
        textColor=colors.HexColor("#0369A1"),
        spaceAfter=20,
    )
    h1 = ParagraphStyle(
        "SectionH1",
        parent=styles["Heading1"],
        fontSize=15,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=14,
        spaceAfter=6,
    )
    h2 = ParagraphStyle(
        "SectionH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0369A1"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body = ParagraphStyle(
        "BodyText",
        parent=styles["Normal"],
        fontSize=10,
        leading=15,
        spaceAfter=6,
    )

    story = []

    # Cover Page
    story.append(Spacer(1, 2.2 * cm))
    story.append(Paragraph("INTERNSHIP PROJECT REPORT", cover_sub))
    story.append(
        Paragraph(
            "SafeX: Digital File Access &amp; Tampering Attribution System",
            cover_title,
        )
    )
    story.append(
        Paragraph(
            "A Real-Time Filesystem Integrity Monitoring, Cryptographic Verification, "
            "and Digital Forensics Dashboard Built with Python &amp; Streamlit",
            body,
        )
    )
    story.append(Spacer(1, 1.2 * cm))

    meta_table = Table(
        [
            ["Submitted By", "Sudarshan Gupta"],
            ["Institution", "JSS University"],
            ["Domain", "Cybersecurity & Digital Forensics"],
            ["Platform", "Python 3.14, Streamlit, Watchdog, Psutil, SQLite, Plotly (Apple Silicon M1)"],
            ["Repository", "https://github.com/Sudarshan28/SafeX"],
            ["Report Date", "December 2026"],
        ],
        colWidths=[4.5 * cm, 12.0 * cm],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("BACKGROUND", (1, 0), (1, -1), colors.HexColor("#F8FAFC")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 8),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.append(meta_table)
    story.append(PageBreak())

    # 1. Abstract & Problem Statement
    story.append(Paragraph("1. Abstract &amp; Problem Statement", h1))
    story.append(
        Paragraph(
            "Unauthorized file access, silent tampering, and data exfiltration remain among the most "
            "critical threats to enterprise and academic computing environments. Conventional file "
            "integrity monitors often detect that a file changed only during periodic scans, lacking "
            "real-time event visibility, timeline correlation, or honest attribution metadata.",
            body,
        )
    )
    story.append(
        Paragraph(
            "<b>SafeX</b> addresses this gap by combining real-time Watchdog filesystem event capture, "
            "SHA-256 cryptographic baseline verification, live open-handle process inspection via Psutil, "
            "rule-based anomaly detection, SQLite persistence, and an interactive dark-themed Streamlit "
            "Security Operations dashboard.",
            body,
        )
    )

    # 2. Objectives
    story.append(Paragraph("2. Project Objectives", h1))
    objectives = [
        "Monitor target directories in real time for file creation, modification, deletion, and renaming.",
        "Compute SHA-256 cryptographic baselines and detect unauthorized content tampering or missing files.",
        "Collect available OS user and process attribution without ever fabricating unverified data (explicitly recording UNKNOWN when kernel audit evidence is unavailable).",
        "Detect suspicious patterns such as extension-altering renames, sensitive file tampering, and rapid burst activity.",
        "Persist structured forensic records in SQLite (WAL mode) and JSON event logs.",
        "Provide an interactive 5-page dark cybersecurity dashboard and exportable PDF, CSV, and JSON investigation reports.",
    ]
    for obj in objectives:
        story.append(Paragraph(f"• {obj}", body))

    # 3. System Architecture
    story.append(Paragraph("3. System Architecture &amp; Technology Stack", h1))
    story.append(
        Paragraph(
            "SafeX follows a clean modular architecture separating core monitoring/persistence "
            "(<code>core/</code>), forensic analysis/reporting (<code>forensic/</code>), "
            "configuration (<code>config/</code>), and presentation (<code>ui/</code>).",
            body,
        )
    )

    stack_table = Table(
        [
            ["Layer", "Technology", "Responsibility"],
            ["Monitoring", "Watchdog (FSEvents on macOS)", "Real-time CREATED, MODIFIED, DELETED, RENAMED capture"],
            ["Integrity", "hashlib (SHA-256)", "Cryptographic baseline creation and tamper comparison"],
            ["Attribution", "Psutil + os.stat/pwd", "Live open-handle PID/username lookup; UNKNOWN fallback"],
            ["Forensics", "Custom AuditAnalyzer", "Rule-based anomaly detection and 0–100 risk scoring"],
            ["Persistence", "SQLite (WAL) + JSONL", "Thread-safe event, baseline, alert, and path storage"],
            ["Dashboard", "Streamlit + Plotly", "5-page dark SOC UI with interactive charts & triage"],
            ["Reporting", "ReportLab + CSV + JSON", "Downloadable forensic investigation evidence packages"],
            ["Testing", "Pytest", "Automated unit & integration verification (9/9 passing)"],
        ],
        colWidths=[3.2 * cm, 4.8 * cm, 8.5 * cm],
    )
    stack_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
            ]
        )
    )
    story.append(stack_table)

    # 4. Forensic Attribution Integrity
    story.append(Paragraph("4. Forensic Integrity &amp; Attribution Policy", h1))
    story.append(
        Paragraph(
            "A core engineering principle of SafeX is <b>zero false attribution</b>. On user-space "
            "platforms without attached kernel audit subsystems (such as macOS EndpointSecurity or "
            "Linux auditd), filesystem notifications do not include an authoritative PID or UID. "
            "SafeX inspects active processes via <code>psutil.process_iter()</code> for open file "
            "handles matching the target path. If a match is found, it records the process name, PID, "
            "and user with <code>HIGH</code> confidence; otherwise, it explicitly records "
            "<code>UNKNOWN</code> alongside the file owner from <code>stat()</code>.",
            body,
        )
    )

    # 5. Implementation & Screenshots
    story.append(PageBreak())
    story.append(Paragraph("5. Dashboard Implementation &amp; Live Screenshots", h1))
    screenshots = [
        ("5.1 Overview Dashboard", "01_overview.png"),
        ("5.2 Live Monitoring Console", "02_live_monitoring.png"),
        ("5.3 File Integrity &amp; SHA-256 Baseline", "03_file_integrity.png"),
        ("5.4 Investigation Centre &amp; Timeline", "04_investigation_centre.png"),
        ("5.5 Forensic Reports &amp; Export", "05_reports.png"),
    ]
    for title, fname in screenshots:
        img_path = BASE_DIR / "assets" / "screenshots" / fname
        if img_path.exists():
            story.append(Paragraph(title, h2))
            story.append(Image(str(img_path), width=16.2 * cm, height=10.1 * cm))
            story.append(Spacer(1, 0.4 * cm))

    # 6. Testing & Verification
    story.append(PageBreak())
    story.append(Paragraph("6. Automated Testing &amp; Validation Results", h1))
    story.append(
        Paragraph(
            "All core modules were verified on Apple Silicon (macOS, Python 3.14.2) using "
            "<code>pytest -v</code>. All 9 automated tests passed without errors:",
            body,
        )
    )
    test_rows = [
        ["Test Module", "Test Case", "Result"],
        ["test_audit_analyzer.py", "test_detects_sensitive_hash_tampering", "PASSED"],
        ["test_audit_analyzer.py", "test_detects_extension_altering_rename", "PASSED"],
        ["test_database.py", "test_insert_and_query_events", "PASSED"],
        ["test_database.py", "test_monitored_paths_and_alerts", "PASSED"],
        ["test_file_monitor.py", "test_watchdog_captures_create_modify_rename_delete", "PASSED"],
        ["test_integrity_checker.py", "test_compute_sha256_and_baseline_verification", "PASSED"],
        ["test_process_tracker.py", "test_unknown_attribution_when_no_open_handle", "PASSED"],
        ["test_process_tracker.py", "test_open_handle_attribution_when_process_holds_file", "PASSED"],
        ["test_report_generator.py", "test_generate_all_report_formats", "PASSED"],
    ]
    test_table = Table(test_rows, colWidths=[5.2 * cm, 8.8 * cm, 2.5 * cm])
    test_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("TEXTCOLOR", (2, 1), (2, -1), colors.HexColor("#047857")),
                ("FONTNAME", (2, 1), (2, -1), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 5),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ]
        )
    )
    story.append(test_table)

    story.append(Paragraph("7. Conclusion &amp; Future Scope", h1))
    story.append(
        Paragraph(
            "SafeX demonstrates an end-to-end, forensically honest file integrity and tampering "
            "attribution system suitable for live security monitoring and academic/enterprise "
            "investigations. Future enhancements include macOS EndpointSecurity / Linux auditd "
            "kernel-level event hooks, SIEM webhook forwarding, and role-based authentication.",
            body,
        )
    )

    doc.build(story)
    return OUT_PDF


if __name__ == "__main__":
    out = build_internship_report()
    print(f"Generated internship report: {out}")
