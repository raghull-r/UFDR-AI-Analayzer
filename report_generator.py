"""Forensic investigation report generator (PDF, CSV, and preview payloads)."""

from __future__ import annotations

import csv
import io
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fpdf import FPDF
from fpdf.enums import XPos, YPos
from sqlmodel import Session, select

from forensic_analytics import (
    build_contact_network,
    build_unified_timeline,
    compute_suspicious_findings,
    detect_unusual_sequences,
    get_dashboard_metrics,
)
from forensic_integrity import log_audit_event, verify_case_integrity
from models import Case, ReportRecord


def _safe_pdf_text(text: Any) -> str:
    """Sanitize text for standard PDF core fonts (latin-1 safe, no encoding crashes)."""
    if text is None:
        return ""
    s = str(text)
    replacements = {
        "\u2192": "->",
        "\u2194": "<->",
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2026": "...",
    }
    for src, dst in replacements.items():
        s = s.replace(src, dst)
    return s.encode("latin-1", errors="replace").decode("latin-1")


class ForensicPDF(FPDF):
    """Corporate-styled PDF forensic report layout."""

    def __init__(self, case_title: str, generated_at: str):
        super().__init__()
        self.case_title = _safe_pdf_text(case_title)
        self.generated_at = _safe_pdf_text(generated_at)
        self.set_auto_page_break(auto=True, margin=18)

    def header(self):
        self.set_fill_color(11, 17, 32)
        self.rect(0, 0, 210, 16, "F")
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(248, 250, 252)
        self.set_xy(12, 5)
        self.cell(120, 6, "UFDR AI ANALYZER // DIGITAL FORENSIC REPORT", new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(148, 163, 184)
        self.cell(0, 6, self.generated_at, align="R", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_xy(self.l_margin, 20)

    def footer(self):
        self.set_y(-13)
        self.set_draw_color(203, 213, 225)
        self.line(12, self.get_y(), 198, self.get_y())
        self.set_font("Helvetica", "", 8)
        self.set_text_color(100, 116, 139)
        self.cell(120, 8, f"Case: {self.case_title} | Confidential Forensic Work Product", align="L", new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.cell(0, 8, f"Page {self.page_no()}/{{nb}}", align="R", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def section_heading(self, title: str, tag: str = ""):
        self.ln(3)
        self.set_x(self.l_margin)
        self.set_fill_color(23, 32, 51)
        self.set_text_color(248, 250, 252)
        self.set_font("Helvetica", "B", 11)
        label = f"  {_safe_pdf_text(title)}"
        if tag:
            label += f"  [{_safe_pdf_text(tag)}]"
        self.cell(self.epw, 8, label, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(2)
        self.set_text_color(15, 23, 42)


def build_report_payload(
    session: Session,
    case_id: Optional[int] = None,
    ai_analyzer: Any = None,
    include_ai_summary: bool = False,
    title: Optional[str] = None,
) -> Dict[str, Any]:
    """Build complete forensic report data strictly from SQLite records."""
    case_obj = (
        session.exec(select(Case).where(Case.id == case_id)).first()
        if case_id is not None
        else session.exec(select(Case)).first()
    )

    metrics = get_dashboard_metrics(session, case_id)
    findings = compute_suspicious_findings(session, case_id)
    timeline = build_unified_timeline(session, case_id)
    sequences = detect_unusual_sequences(timeline)
    network = build_contact_network(session, case_id)
    integrity = verify_case_integrity(session, case_id=case_id, actor="Report Engine")

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    case_name = case_obj.case_name if case_obj else "Default Forensic Case"
    report_title = title or f"Forensic Investigation Report - {case_name}"

    # Chronological summary (flagged + key events)
    key_timeline = [
        e for e in timeline if e["risk_level"] in {"critical", "high", "medium"} or e["category"] == "Incident"
    ][:40]

    # AI section (clearly labeled as AI-generated interpretation)
    ai_interpretation = ""
    if include_ai_summary and ai_analyzer and ai_analyzer.is_available():
        ctx = ai_analyzer.build_grounded_evidence_context(
            session,
            user_query="Executive investigation summary of suspicious activities, key suspects, and risk assessment",
            case_id=case_id,
        )
        ai_interpretation = ai_analyzer.generate_executive_summary(ctx)
    else:
        ai_interpretation = (
            "AI narrative synthesis was not requested or AI service is offline. "
            "Conclusions below are derived strictly from deterministic rule scoring and recorded database artifacts."
        )

    # Deterministic conclusion grounded in counts
    counts = metrics["counts"]
    conclusion = (
        f"Examination of {counts['total_records']} extracted database records "
        f"({counts['messages']} messages, {counts['calls']} calls, {counts['contacts']} contacts, "
        f"{counts['media']} media files, {counts['locations']} location pings, {counts['wifi']} Wi-Fi logs, "
        f"and {counts['incidents']} incident alerts) identified {len(findings)} flagged evidence items "
        f"and {len(sequences)} unusual chronological activity sequences. "
        f"Evidence integrity status: {integrity['overall_status'].upper()} "
        f"({integrity['counts']['verified']}/{integrity['counts']['total']} artifacts SHA-256 verified)."
    )

    return {
        "title": report_title,
        "generated_at": generated_at,
        "case": {
            "id": case_obj.id if case_obj else None,
            "case_name": case_name,
            "device_name": case_obj.device_name if case_obj else "N/A",
            "owner": case_obj.owner if case_obj else "N/A",
            "extraction_date": case_obj.extraction_date if case_obj else "N/A",
            "source_folder": case_obj.source_folder if case_obj else "N/A",
        },
        "metrics": metrics,
        "integrity": integrity,
        "findings": findings,
        "sequences": sequences,
        "timeline_highlights": key_timeline,
        "top_contacts": network["nodes"][:15],
        "top_links": network["edges"][:15],
        "network_anomalies": network["anomalies"],
        "ai_interpretation": ai_interpretation,
        "conclusion": conclusion,
    }


def generate_pdf_report(payload: Dict[str, Any], output_path: str) -> str:
    """Render a polished corporate PDF forensic investigation report."""
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    pdf = ForensicPDF(payload["case"]["case_name"], payload["generated_at"])
    pdf.alias_nb_pages()
    pdf.add_page()

    # Title block
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(15, 23, 42)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 8, _safe_pdf_text(payload["title"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(
        pdf.epw,
        5,
        _safe_pdf_text(
            f"Generated: {payload['generated_at']} | Device: {payload['case']['device_name']} | Owner: {payload['case']['owner']}"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(2)

    # 1. Investigation Overview & Integrity
    pdf.section_heading("1. Investigation Overview & Evidence Integrity", "VERIFIED FACTS")
    pdf.set_font("Helvetica", "", 9)
    c = payload["case"]
    integ = payload["integrity"]
    overview_rows = [
        ("Case Name", c["case_name"]),
        ("Target Device / Owner", f"{c['device_name']} / {c['owner']}"),
        ("Extraction Timestamp", str(c["extraction_date"])),
        (
            "SHA-256 Integrity Check",
            f"{integ['overall_status'].upper()} "
            f"({integ['counts']['verified']} verified, {integ['counts']['modified']} modified, {integ['counts']['missing']} missing)",
        ),
    ]
    for label, val in overview_rows:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(52, 6, _safe_pdf_text(label + ":"), border=0, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(pdf.epw - 52, 6, _safe_pdf_text(val), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # 2. Evidence Statistics
    pdf.section_heading("2. Evidence Statistics", "VERIFIED COUNTS")
    counts = payload["metrics"]["counts"]
    stat_pairs = [
        ("Total Records", counts["total_records"]),
        ("Messages", counts["messages"]),
        ("Calls", counts["calls"]),
        ("Contacts", counts["contacts"]),
        ("Media Files", counts["media"]),
        ("Location Pings", counts["locations"]),
        ("Wi-Fi Logs", counts["wifi"]),
        ("Incident Alerts", counts["incidents"]),
        ("High/Critical Flags", counts["high_critical"]),
    ]
    pdf.set_font("Helvetica", "", 9)
    col_w = pdf.epw / 3.0
    for idx, (lbl, val) in enumerate(stat_pairs):
        pdf.set_fill_color(241, 245, 249)
        is_row_end = (idx + 1) % 3 == 0
        pdf.cell(
            col_w,
            7,
            _safe_pdf_text(f" {lbl}: {val}"),
            border=1,
            fill=True,
            new_x=XPos.LMARGIN if is_row_end else XPos.RIGHT,
            new_y=YPos.NEXT if is_row_end else YPos.TOP,
        )
    if len(stat_pairs) % 3 != 0:
        pdf.ln(7)

    # 3. Important & Suspicious Findings (Verified Evidence)
    pdf.section_heading("3. Suspicious Activity & Key Findings", "VERIFIED EVIDENCE")
    findings = payload["findings"]
    if not findings:
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(pdf.epw, 6, "No high or critical findings recorded.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        for f in findings[:25]:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(185, 28, 28) if f["severity"] == "critical" else pdf.set_text_color(180, 83, 9)
            pdf.multi_cell(
                pdf.epw,
                5,
                _safe_pdf_text(f"[{f['severity'].upper()}] {f['evidence_ref']} | {f['timestamp']} | {f['title']}"),
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
            pdf.set_text_color(15, 23, 42)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.multi_cell(pdf.epw, 4.5, _safe_pdf_text(f"Parties: {f['parties']}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.multi_cell(pdf.epw, 4.5, _safe_pdf_text(f"Evidence: {f['summary'][:260]}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_text_color(71, 85, 105)
            pdf.multi_cell(pdf.epw, 4.5, _safe_pdf_text(f"Basis: {f['explanation']}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_text_color(15, 23, 42)
            pdf.ln(1.5)

    # 4. Chronological Event & Sequence Summary
    pdf.section_heading("4. Chronological Timeline & Sequence Analysis", "ANALYTICAL OBSERVATION")
    if payload["sequences"]:
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(pdf.epw, 6, "Detected Activity Sequences:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8.5)
        for seq in payload["sequences"][:12]:
            pdf.multi_cell(
                pdf.epw,
                4.5,
                _safe_pdf_text(f"* [{seq['severity'].upper()}] {seq['sequence_type']} ({seq['start_time']}): {seq['description']}"),
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
        pdf.ln(2)

    pdf.set_font("Helvetica", "B", 9)
    pdf.cell(pdf.epw, 6, "Key Chronological Events:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 8)
    for ev in payload["timeline_highlights"][:20]:
        pdf.multi_cell(
            pdf.epw,
            4.5,
            _safe_pdf_text(
                f"{ev['timestamp']} | {ev['event_uid']} ({ev['category']}) | {ev['actor']} -> {ev['counterparty']} | {ev['summary'][:120]}"
            ),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

    # 5. Contact Relationship Insights
    pdf.section_heading("5. Contact Relationship Insights", "ANALYTICAL OBSERVATION")
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.cell(55, 6, "Contact / Identifier", border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(25, 6, "Msgs", border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(25, 6, "Calls", border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(30, 6, "High-Risk", border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(30, 6, "Odd-Hour", border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(21, 6, "Degree", border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "", 8)
    for node in payload["top_contacts"][:12]:
        pdf.cell(55, 5.5, _safe_pdf_text(str(node["Contact Name"])[:28]), border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(25, 5.5, str(node["Messages"]), border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(25, 5.5, str(node["Calls"]), border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(30, 5.5, str(node["High-Risk Events"]), border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(30, 5.5, str(node["Odd-Hour Events"]), border=1, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.cell(21, 5.5, str(node["Connections"]), border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    if payload["network_anomalies"]:
        pdf.ln(2)
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(pdf.epw, 5, "Network Anomalies:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8)
        for anom in payload["network_anomalies"][:10]:
            pdf.multi_cell(pdf.epw, 4.5, _safe_pdf_text(f"* {anom}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # 6. AI-Generated Interpretation & Conclusions
    pdf.section_heading("6. Investigation Conclusions & AI Interpretation", "SEPARATED FROM FACTS")
    pdf.set_font("Helvetica", "B", 9)
    pdf.cell(pdf.epw, 6, "Verified Investigation Summary:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.multi_cell(pdf.epw, 5, _safe_pdf_text(payload["conclusion"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 9)
    pdf.cell(pdf.epw, 6, "AI-Generated Analytical Interpretation (Advisory Only):", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.multi_cell(pdf.epw, 4.8, _safe_pdf_text(payload["ai_interpretation"]), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.output(output_path)
    return output_path


def generate_findings_csv_bytes(findings: List[Dict[str, Any]]) -> bytes:
    """Export findings list to UTF-8 CSV bytes."""
    buf = io.StringIO()
    fieldnames = ["severity", "evidence_ref", "timestamp", "title", "parties", "summary", "explanation"]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in findings:
        writer.writerow({k: row.get(k, "") for k in fieldnames})
    return buf.getvalue().encode("utf-8")


def save_report_and_record(
    session: Session,
    payload: Dict[str, Any],
    reports_dir: str = "reports",
    actor: str = "Investigator",
) -> ReportRecord:
    """Write PDF and CSV artifacts to disk and register in ReportRecord + AuditLog."""
    os.makedirs(reports_dir, exist_ok=True)
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    pdf_path = os.path.join(reports_dir, f"ufdr_forensic_report_{ts_slug}.pdf")
    csv_path = os.path.join(reports_dir, f"ufdr_findings_{ts_slug}.csv")

    generate_pdf_report(payload, pdf_path)
    with open(csv_path, "wb") as f:
        f.write(generate_findings_csv_bytes(payload["findings"]))

    record = ReportRecord(
        case_id=payload["case"]["id"],
        title=payload["title"],
        report_type="pdf+csv",
        file_path=pdf_path,
        csv_path=csv_path,
        record_count=payload["metrics"]["counts"]["total_records"],
        summary_excerpt=payload["conclusion"][:300],
    )
    session.add(record)
    log_audit_event(
        session=session,
        action="Investigation Report Generated",
        category="report",
        target=os.path.basename(pdf_path),
        details=f"Findings={len(payload['findings'])}, TotalRecords={record.record_count}",
        status="success",
        actor=actor,
        case_id=payload["case"]["id"],
        commit=False,
    )
    session.commit()
    session.refresh(record)
    return record
