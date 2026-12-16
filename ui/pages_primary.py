"""Primary investigation pages: Dashboard, Case Management, Evidence Explorer, Timeline, Network."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import date
from typing import Any, Dict, List, Optional

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from sqlmodel import Session, select

from forensic_analytics import (
    build_contact_lookup,
    build_contact_network,
    build_unified_timeline,
    compute_suspicious_findings,
    create_network_figure,
    detect_unusual_sequences,
    get_dashboard_metrics,
    resolve_party_label,
    score_dataset_forensics,
)
from forensic_integrity import log_audit_event, safe_extract_ufdr_zip, verify_case_integrity
from ingest_ufdr import ingest_from_folder
from models import AuditLog, Call, Case, Contact, EvidenceArtifact, Incident, LocationLog, MediaFile, Message, WifiLog
from ui.components import (
    render_alert_banner,
    render_empty_state,
    render_finding_card,
    render_kpi_card,
    render_page_header,
    render_section_heading,
    status_badge_html,
)
from ui.theme import apply_plotly_dark_theme

RISK_COLORS = {
    "critical": "#EF4444",
    "high": "#F59E0B",
    "medium": "#06B6D4",
    "low": "#22C55E",
    "unknown": "#64748B",
}


def render_dashboard_page(engine, case_id: Optional[int], active_case: Optional[Case]) -> None:
    """Render the executive Digital Forensics Dashboard backed by real SQLite metrics."""
    case_badge = active_case.case_name if active_case else "All Cases"
    render_page_header(
        "Investigation Command Dashboard",
        "Real-time digital evidence overview, risk distribution, and communication telemetry.",
        icon_name="dashboard",
        badge_text=case_badge,
        badge_tone="info",
    )

    with Session(engine) as session:
        metrics = get_dashboard_metrics(session, case_id)
        findings = compute_suspicious_findings(session, case_id)

    counts = metrics["counts"]
    if counts["total_records"] == 0:
        render_empty_state(
            "No Evidence Loaded",
            "Import a UFDR extraction folder or ZIP archive in Case Management to populate forensic telemetry.",
            command_hint="python ingest_ufdr.py fake_ufdr",
        )
        return

    # KPI Row
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_kpi_card(
            "Total Evidence",
            f"{counts['total_records']:,}",
            f"{counts['incidents']} alerts | {counts['locations']} GPS pings",
            accent="#3B82F6",
            icon_name="evidence",
        )
    with c2:
        render_kpi_card(
            "Messages",
            f"{counts['messages']:,}",
            f"{counts['high_critical']} flagged high/critical",
            accent="#06B6D4",
            icon_name="message",
        )
    with c3:
        render_kpi_card(
            "Voice Calls",
            f"{counts['calls']:,}",
            "Incoming, outgoing & missed",
            accent="#22C55E",
            icon_name="phone",
        )
    with c4:
        render_kpi_card(
            "Contacts",
            f"{counts['contacts']:,}",
            "Extracted address book",
            accent="#F59E0B",
            icon_name="users",
        )
    with c5:
        render_kpi_card(
            "Media Artifacts",
            f"{counts['media']:,}",
            f"{counts['images']} images | {counts['videos']} videos",
            accent="#EF4444" if counts["high_critical"] > 0 else "#3B82F6",
            icon_name="media",
        )

    st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)

    # Row 1 Charts: Risk Distribution & Daily Communication Activity
    col_l, col_r = st.columns([1, 1.45])
    with col_l:
        render_section_heading("Risk-Level Distribution", "alert", "Message risk classification")
        risk_dist = metrics["risk_distribution"]
        order = ["critical", "high", "medium", "low", "unknown"]
        labels = [r.title() for r in order if risk_dist.get(r, 0) > 0]
        values = [risk_dist[r] for r in order if risk_dist.get(r, 0) > 0]
        colors = [RISK_COLORS[r] for r in order if risk_dist.get(r, 0) > 0]
        fig_risk = go.Figure(
            data=[
                go.Pie(
                    labels=labels,
                    values=values,
                    hole=0.58,
                    marker=dict(colors=colors, line=dict(color="#0B1120", width=2)),
                    textinfo="label+value",
                    textfont=dict(color="#F8FAFC", size=12),
                )
            ]
        )
        apply_plotly_dark_theme(fig_risk, height=310)
        st.plotly_chart(fig_risk, width="stretch")

    with col_r:
        render_section_heading("Communication Activity Over Time", "timeline", "Daily messages & calls")
        daily = metrics["daily_activity"]
        if daily:
            df_daily = pd.DataFrame(
                [
                    {"Date": d, "Messages": vals["messages"], "Calls": vals["calls"]}
                    for d, vals in daily.items()
                ]
            )
            fig_daily = go.Figure()
            fig_daily.add_trace(
                go.Bar(name="Messages", x=df_daily["Date"], y=df_daily["Messages"], marker_color="#3B82F6")
            )
            fig_daily.add_trace(
                go.Bar(name="Calls", x=df_daily["Date"], y=df_daily["Calls"], marker_color="#06B6D4")
            )
            fig_daily.update_layout(barmode="group")
            apply_plotly_dark_theme(fig_daily, height=310)
            st.plotly_chart(fig_daily, width="stretch")
        else:
            st.info("No dated communication records available.")

    # Row 2 Charts: Evidence Category Breakdown & Hourly Profile
    col_a, col_b = st.columns([1, 1])
    with col_a:
        render_section_heading("Evidence Category Distribution", "evidence", "Records by table")
        cat_rows = [
            ("Messages", counts["messages"]),
            ("Calls", counts["calls"]),
            ("Contacts", counts["contacts"]),
            ("Media", counts["media"]),
            ("Location", counts["locations"]),
            ("Incidents", counts["incidents"]),
            ("Wi-Fi", counts["wifi"]),
        ]
        df_cat = pd.DataFrame(cat_rows, columns=["Category", "Records"])
        fig_cat = px.bar(
            df_cat,
            x="Records",
            y="Category",
            orientation="h",
            color_discrete_sequence=["#3B82F6"],
        )
        fig_cat.update_layout(yaxis=dict(autorange="reversed"))
        apply_plotly_dark_theme(fig_cat, height=280)
        st.plotly_chart(fig_cat, width="stretch")

    with col_b:
        render_section_heading("24-Hour Activity Profile", "timeline", "Odd-hour window: 00:00-04:59")
        hourly = metrics["hourly_activity"]
        hours = list(range(24))
        vals = [hourly.get(h, 0) for h in hours]
        bar_colors = ["#F59E0B" if h < 5 else "#06B6D4" for h in hours]
        fig_hr = go.Figure(
            data=[go.Bar(x=[f"{h:02d}:00" for h in hours], y=vals, marker_color=bar_colors)]
        )
        apply_plotly_dark_theme(fig_hr, height=280)
        st.plotly_chart(fig_hr, width="stretch")

    # Bottom Row: Important Findings + Recent Investigation Activities
    f_col, a_col = st.columns([1.3, 1])
    with f_col:
        render_section_heading(
            "Priority Investigation Findings",
            "alert",
            f"{len(findings)} evidence-backed flags",
        )
        if findings:
            for item in findings[:5]:
                render_finding_card(item)
        else:
            st.info("No high or critical findings detected in the current case.")

    with a_col:
        render_section_heading("Recent Investigation Activity", "shield", "Chain-of-custody audit trail")
        audits = metrics["recent_audits"]
        if audits:
            st.dataframe(pd.DataFrame(audits), width="stretch", hide_index=True, height=340)
        else:
            st.info("No audit events recorded yet.")


def render_case_management_page(engine, case_id: Optional[int], active_case: Optional[Case]) -> None:
    """Render Case Management, UFDR Import, SHA-256 Integrity Verification, and Audit Logs."""
    render_page_header(
        "Case Management & Evidence Integrity",
        "Manage UFDR extractions, compute SHA-256 cryptographic hashes, and inspect audit logs.",
        icon_name="cases",
        badge_text="Chain of Custody",
        badge_tone="verified",
    )

    tab_case, tab_integrity, tab_import, tab_audit = st.tabs(
        ["Active Cases", "SHA-256 Integrity Verification", "Import UFDR Evidence", "Audit Logs"]
    )

    with tab_case:
        with Session(engine) as session:
            cases = session.exec(select(Case).order_by(Case.id.desc())).all()

        if not cases:
            render_empty_state(
                "No Cases Registered",
                "Import the sample UFDR dataset or upload a UFDR extraction archive.",
                command_hint="python ingest_ufdr.py fake_ufdr",
            )
        else:
            case_rows = [
                {
                    "ID": c.id,
                    "Case Name": c.case_name,
                    "Device": c.device_name or "-",
                    "Owner": c.owner or "-",
                    "Extraction Date": c.extraction_date or "-",
                    "Contacts": c.total_contacts,
                    "Messages": c.total_messages,
                    "Calls": c.total_calls,
                    "Media": c.total_media,
                    "Status": c.status,
                }
                for c in cases
            ]
            st.dataframe(pd.DataFrame(case_rows), width="stretch", hide_index=True)

            if active_case:
                st.markdown("---")
                col1, col2 = st.columns([2, 1])
                with col1:
                    st.markdown(f"**Selected Case:** `{active_case.case_name}` (Case ID #{active_case.id})")
                    st.markdown(f"**Source Path:** `{active_case.source_folder or 'N/A'}`")
                    st.markdown(f"**Notes:** {active_case.notes or 'No case notes recorded.'}")
                with col2:
                    if st.button("Re-run Forensic Risk Scoring", type="primary", key="rescore_btn"):
                        with Session(engine) as session:
                            res = score_dataset_forensics(session, case_id=active_case.id, overwrite_ai=False)
                            log_audit_event(
                                session,
                                action="Forensic Rule Re-Scoring",
                                category="analytics",
                                target=active_case.case_name,
                                details=f"Messages={res['messages_scored']}, Calls={res['calls_scored']}",
                                case_id=active_case.id,
                            )
                        st.success(
                            f"Scored {res['messages_scored']} messages and {res['calls_scored']} calls."
                        )
                        st.rerun()

    with tab_integrity:
        render_section_heading(
            "Cryptographic File Integrity (SHA-256)",
            "shield",
            "Read-only verification against baseline import hashes",
        )
        col_btn, col_info = st.columns([1, 2.5])
        with col_btn:
            run_verify = st.button("Verify Evidence Integrity Now", type="primary", key="verify_integrity_btn")
        with col_info:
            st.caption("Original evidence files are opened strictly in read-only binary mode and are never modified.")

        if run_verify:
            with Session(engine) as session:
                report = verify_case_integrity(session, case_id=case_id)
                st.session_state["last_integrity_report"] = report

        with Session(engine) as session:
            stmt = select(EvidenceArtifact)
            if case_id is not None:
                stmt = stmt.where(EvidenceArtifact.case_id == case_id)
            artifacts = session.exec(stmt).all()

        last_rep = st.session_state.get("last_integrity_report")
        if last_rep:
            c = last_rep["counts"]
            status = last_rep["overall_status"]
            tone = "success" if status == "verified" else ("critical" if status == "compromised" else "warning")
            render_alert_banner(
                tone,
                f"Integrity Verification Status: {status.upper()}",
                f"Verified: {c['verified']} | Modified: {c['modified']} | Missing: {c['missing']} | Total Tracked: {c['total']}",
            )

        if artifacts:
            art_df = pd.DataFrame(
                [
                    {
                        "Artifact": a.relative_path,
                        "Type": a.artifact_type,
                        "Size (Bytes)": a.file_size,
                        "SHA-256 Digest": a.sha256_hash,
                        "Status": a.integrity_status.upper(),
                        "Imported At": a.imported_at,
                        "Last Verified": a.last_verified_at or "-",
                    }
                    for a in artifacts
                ]
            )
            st.dataframe(art_df, width="stretch", hide_index=True, height=380)
        else:
            render_empty_state(
                "No SHA-256 Baseline Records",
                "Re-import the UFDR folder to generate SHA-256 integrity baselines for all data and media files.",
            )

    with tab_import:
        render_section_heading("Import UFDR Extraction", "cases", "Ingest local folder or ZIP archive")
        imp_col1, imp_col2 = st.columns(2)

        with imp_col1:
            st.markdown("##### Option A: Import Local UFDR Directory")
            folder_input = st.text_input("UFDR Folder Path", value="fake_ufdr", key="import_folder_path")
            custom_name = st.text_input("Case Name (optional)", placeholder="Auto-detected from manifest", key="import_case_name")
            replace_flag = st.checkbox("Replace existing case if same folder", value=True, key="import_replace")
            if st.button("Ingest UFDR Folder", type="primary", key="ingest_folder_btn"):
                if not os.path.isdir(folder_input):
                    st.error(f"Directory not found: {folder_input}")
                else:
                    with st.spinner("Ingesting UFDR records and computing SHA-256 hashes..."):
                        summary = ingest_from_folder(
                            folder_input,
                            case_name=custom_name.strip() or None,
                            replace_existing=replace_flag,
                        )
                        st.session_state["active_case_id"] = summary["case_id"]
                    st.success(
                        f"Imported Case #{summary['case_id']}: {summary['messages']} messages, "
                        f"{summary['calls']} calls, {summary['contacts']} contacts, {summary['media']} media files, "
                        f"{summary['artifacts']} SHA-256 baselines."
                    )
                    st.rerun()

        with imp_col2:
            st.markdown("##### Option B: Upload UFDR ZIP Archive")
            uploaded_zip = st.file_uploader("Upload UFDR .zip bundle", type=["zip"], key="ufdr_zip_upload")
            zip_case_name = st.text_input("Archive Case Name (optional)", key="zip_case_name")
            if uploaded_zip is not None and st.button("Extract & Ingest ZIP", type="primary", key="ingest_zip_btn"):
                try:
                    os.makedirs("imported_cases", exist_ok=True)
                    dest = tempfile.mkdtemp(prefix="ufdr_", dir="imported_cases")
                    extracted_root = safe_extract_ufdr_zip(uploaded_zip, dest)
                    summary = ingest_from_folder(
                        extracted_root,
                        case_name=zip_case_name.strip() or uploaded_zip.name.replace(".zip", ""),
                        replace_existing=False,
                    )
                    st.session_state["active_case_id"] = summary["case_id"]
                    st.success(f"Extracted and imported Case #{summary['case_id']} successfully.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Archive import failed: {exc}")

    with tab_audit:
        render_section_heading("Chain-of-Custody Audit Log", "shield", "All forensic actions recorded")
        with Session(engine) as session:
            audit_rows = session.exec(select(AuditLog).order_by(AuditLog.id.desc()).limit(200)).all()
        if audit_rows:
            df_audit = pd.DataFrame(
                [
                    {
                        "ID": a.id,
                        "Timestamp": a.timestamp,
                        "Category": a.category,
                        "Action": a.action,
                        "Actor": a.actor,
                        "Target": a.target or "-",
                        "Details": a.details or "-",
                        "Status": a.status,
                    }
                    for a in audit_rows
                ]
            )
            st.dataframe(df_audit, width="stretch", hide_index=True, height=400)
        else:
            st.info("No audit log entries recorded.")


def render_evidence_explorer_page(engine, case_id: Optional[int]) -> None:
    """Render modern Evidence Explorer across Messages, Calls, Contacts, System Logs, and Incidents."""
    render_page_header(
        "Forensic Evidence Explorer",
        "Inspect extracted communications, call detail records, contacts, geolocation pings, and alerts.",
        icon_name="evidence",
    )

    with Session(engine) as session:
        lookup = build_contact_lookup(session, case_id)

        def _q(model):
            stmt = select(model)
            return stmt.where(model.case_id == case_id) if case_id is not None else stmt

        messages = session.exec(_q(Message)).all()
        calls = session.exec(_q(Call)).all()
        contacts = session.exec(_q(Contact)).all()
        locations = session.exec(_q(LocationLog)).all()
        wifis = session.exec(_q(WifiLog)).all()
        incidents = session.exec(_q(Incident)).all()

    t_msg, t_call, t_ct, t_sys, t_inc = st.tabs(
        [
            f"Messages ({len(messages)})",
            f"Calls ({len(calls)})",
            f"Contacts ({len(contacts)})",
            f"Location & Wi-Fi ({len(locations) + len(wifis)})",
            f"Incident Alerts ({len(incidents)})",
        ]
    )

    with t_msg:
        f1, f2, f3 = st.columns([2, 1, 1])
        with f1:
            q_msg = st.text_input("Filter messages", placeholder="Search text, sender, receiver...", key="ev_msg_q")
        with f2:
            risk_opts = sorted({(m.risk_level or "unknown").lower() for m in messages})
            sel_risk = st.multiselect("Risk Level", options=risk_opts, default=risk_opts, key="ev_msg_risk")
        with f3:
            src_opts = sorted({(m.source or "unknown").lower() for m in messages})
            sel_src = st.multiselect("Source App", options=src_opts, default=src_opts, key="ev_msg_src")

        filtered_msgs = [
            m
            for m in messages
            if (m.risk_level or "unknown").lower() in sel_risk
            and (m.source or "unknown").lower() in sel_src
            and (
                not q_msg
                or q_msg.lower() in f"{m.sender} {m.receiver} {m.body} {m.flagged_keywords}".lower()
            )
        ]

        if filtered_msgs:
            msg_df = pd.DataFrame(
                [
                    {
                        "Ref": f"MSG #{m.id}",
                        "Timestamp": m.timestamp,
                        "Source": (m.source or "-").upper(),
                        "Sender": resolve_party_label(m.sender, lookup),
                        "Receiver": resolve_party_label(m.receiver, lookup),
                        "Message Body": m.body,
                        "Risk": (m.risk_level or "unknown").upper(),
                        "Sentiment": m.sentiment_score,
                    }
                    for m in filtered_msgs
                ]
            )
            st.dataframe(msg_df, width="stretch", hide_index=True, height=340)

            sel_id = st.selectbox(
                "Inspect Original Evidence Record",
                options=[m.id for m in filtered_msgs],
                format_func=lambda mid: f"MSG #{mid}",
                key="ev_msg_inspect",
            )
            chosen = next((m for m in filtered_msgs if m.id == sel_id), None)
            if chosen:
                with st.expander(f"Original Evidence Detail — MSG #{chosen.id}", expanded=True):
                    c1, c2 = st.columns([2, 1])
                    with c1:
                        st.markdown(f"**Full Content:**")
                        st.code(chosen.body or "", language=None)
                        if chosen.risk_reasons and chosen.risk_reasons != "[]":
                            st.markdown(f"**Flagged Reasons:** `{chosen.risk_reasons}`")
                        if chosen.ai_summary:
                            st.markdown(f"**AI Summary:** {chosen.ai_summary}")
                    with c2:
                        st.markdown(
                            status_badge_html((chosen.risk_level or "unknown").upper(), chosen.risk_level or "unknown"),
                            unsafe_allow_html=True,
                        )
                        st.markdown(f"**Timestamp:** {chosen.timestamp}")
                        st.markdown(f"**Source:** {chosen.source or 'N/A'}")
                        st.markdown(f"**Attachments:** {chosen.attachments or 'None'}")
        else:
            render_empty_state("No Matching Messages", "Adjust your risk, source, or keyword filters.")

    with t_call:
        c1, c2, c3 = st.columns([2, 1, 1])
        with c1:
            q_call = st.text_input("Filter calls", placeholder="Search caller or callee...", key="ev_call_q")
        with c2:
            ctype_opts = sorted({(c.type or "unknown").lower() for c in calls})
            sel_ctype = st.multiselect("Call Type", options=ctype_opts, default=ctype_opts, key="ev_call_type")
        with c3:
            crisk_opts = sorted({(c.risk_level or "unknown").lower() for c in calls})
            sel_crisk = st.multiselect("Risk Level", options=crisk_opts, default=crisk_opts, key="ev_call_risk")

        filtered_calls = [
            c
            for c in calls
            if (c.type or "unknown").lower() in sel_ctype
            and (c.risk_level or "unknown").lower() in sel_crisk
            and (not q_call or q_call.lower() in f"{c.caller} {c.callee}".lower())
        ]
        if filtered_calls:
            call_df = pd.DataFrame(
                [
                    {
                        "Ref": f"CALL #{c.id}",
                        "Timestamp": c.timestamp,
                        "Caller": resolve_party_label(c.caller, lookup),
                        "Callee": resolve_party_label(c.callee, lookup),
                        "Type": (c.type or "-").title(),
                        "Duration (s)": c.duration or 0,
                        "Pattern": c.call_pattern or "normal",
                        "Risk": (c.risk_level or "unknown").upper(),
                    }
                    for c in filtered_calls
                ]
            )
            st.dataframe(call_df, width="stretch", hide_index=True, height=380)
            m1, m2, m3 = st.columns(3)
            durations = [c.duration or 0 for c in filtered_calls]
            m1.metric("Filtered Calls", len(filtered_calls))
            m2.metric("Average Duration", f"{sum(durations) / len(durations):.1f}s")
            m3.metric("Total Duration", f"{sum(durations) // 60}m {sum(durations) % 60}s")
        else:
            render_empty_state("No Matching Call Records", "Adjust call filters to view records.")

    with t_ct:
        q_ct = st.text_input("Search contacts", placeholder="Name, phone number, or email...", key="ev_ct_q")
        filtered_ct = [
            ct
            for ct in contacts
            if not q_ct or q_ct.lower() in f"{ct.name} {ct.phone} {ct.email} {ct.notes}".lower()
        ]
        if filtered_ct:
            ct_df = pd.DataFrame(
                [
                    {
                        "Ref": f"CONTACT #{ct.id}",
                        "Name": ct.name or "Unnamed",
                        "Phone": ct.phone or "-",
                        "Email": ct.email or "-",
                        "Notes": ct.notes or "-",
                    }
                    for ct in filtered_ct
                ]
            )
            st.dataframe(ct_df, width="stretch", hide_index=True, height=400)
        else:
            render_empty_state("No Matching Contacts", "Try another search query.")

    with t_sys:
        loc_col, wifi_col = st.columns([1.4, 1])
        with loc_col:
            render_section_heading("GPS Location Telemetry", "timeline", f"{len(locations)} coordinates")
            if locations:
                loc_df = pd.DataFrame(
                    [
                        {
                            "Ref": f"LOC #{l.id}",
                            "Timestamp": l.timestamp,
                            "Latitude": l.latitude,
                            "Longitude": l.longitude,
                        }
                        for l in locations
                    ]
                )
                fig_loc = px.scatter(
                    loc_df,
                    x="Longitude",
                    y="Latitude",
                    hover_data=["Ref", "Timestamp"],
                    color_discrete_sequence=["#06B6D4"],
                )
                apply_plotly_dark_theme(fig_loc, height=300)
                st.plotly_chart(fig_loc, width="stretch")
                st.dataframe(loc_df, width="stretch", hide_index=True, height=220)
            else:
                st.info("No location logs ingested.")
        with wifi_col:
            render_section_heading("Wi-Fi Associations", "shield", f"{len(wifis)} entries")
            if wifis:
                wifi_df = pd.DataFrame(
                    [
                        {"Ref": f"WIFI #{w.id}", "Timestamp": w.timestamp, "SSID": w.ssid, "BSSID": w.bssid}
                        for w in wifis
                    ]
                )
                st.dataframe(wifi_df, width="stretch", hide_index=True, height=300)
            else:
                st.info("No Wi-Fi logs ingested.")

    with t_inc:
        if incidents:
            for inc in incidents:
                render_finding_card(
                    {
                        "severity": (inc.risk_level or "high").lower(),
                        "title": f"Incident: {inc.incident_type}",
                        "evidence_ref": f"INC #{inc.id}",
                        "timestamp": inc.timestamp or "-",
                        "summary": inc.detail or "",
                        "parties": inc.related_phones or "Device Owner",
                        "explanation": f"Location: {inc.location or 'N/A'} | Media: {inc.media_ref or 'N/A'}",
                    }
                )
        else:
            render_empty_state("No Pre-Flagged Incidents", "No incidents.json records found for this case.")


def render_timeline_page(engine, case_id: Optional[int]) -> None:
    """Render Advanced Forensic Timeline Analysis with sequence detection and event inspector."""
    render_page_header(
        "Forensic Timeline Analysis",
        "Unified chronological reconstruction of messages, calls, locations, Wi-Fi, and incidents.",
        icon_name="timeline",
    )

    with Session(engine) as session:
        events = build_unified_timeline(session, case_id)

    if not events:
        render_empty_state("No Timeline Events", "Import UFDR evidence first to construct a chronological timeline.")
        return

    dated = [e["dt"] for e in events if e["dt"] is not None]
    min_d = min(dated).date() if dated else date.today()
    max_d = max(dated).date() if dated else date.today()

    c1, c2, c3, c4 = st.columns([1.2, 1.2, 1.2, 1.4])
    with c1:
        date_range = st.date_input("Date Window", value=(min_d, max_d), min_value=min_d, max_value=max_d, key="tl_dates")
    with c2:
        cats = ["Message", "Call", "Location", "Wi-Fi", "Incident"]
        sel_cats = st.multiselect("Categories", options=cats, default=cats, key="tl_cats")
    with c3:
        risks = ["critical", "high", "medium", "low", "unknown"]
        sel_risks = st.multiselect("Risk Levels", options=risks, default=risks, key="tl_risks")
    with c4:
        contact_q = st.text_input("Contact / Identifier Filter", placeholder="Name or phone...", key="tl_contact")

    start_d = date_range[0] if isinstance(date_range, (tuple, list)) and len(date_range) >= 1 else min_d
    end_d = date_range[1] if isinstance(date_range, (tuple, list)) and len(date_range) >= 2 else max_d

    filtered = []
    for ev in events:
        if ev["category"] not in sel_cats or ev["risk_level"] not in sel_risks:
            continue
        if ev["dt"] and (ev["dt"].date() < start_d or ev["dt"].date() > end_d):
            continue
        if contact_q and contact_q.lower() not in f"{ev['actor']} {ev['counterparty']} {ev['summary']}".lower():
            continue
        filtered.append(ev)

    sequences = detect_unusual_sequences(filtered)

    # Unusual Sequences Panel
    if sequences:
        with st.expander(f"Detected Unusual Activity Sequences ({len(sequences)})", expanded=True):
            for seq in sequences[:12]:
                render_finding_card(
                    {
                        "severity": seq["severity"],
                        "title": seq["sequence_type"],
                        "evidence_ref": seq["anchor_event"],
                        "timestamp": seq["start_time"],
                        "summary": seq["description"],
                        "parties": ", ".join(seq["related_events"][:4]),
                        "explanation": "Temporal correlation across forensic event streams",
                    }
                )

    if not filtered:
        render_empty_state("No Events Match Filters", "Widen the date range or clear contact/category filters.")
        return

    # Interactive Plotly Timeline Scatter
    plot_df = pd.DataFrame(
        [
            {
                "Timestamp": e["dt"] or e["timestamp"],
                "Category": e["category"],
                "Risk": e["risk_level"].title(),
                "Event": e["event_uid"],
                "Actor": e["actor"],
                "Summary": e["summary"][:90],
            }
            for e in filtered
            if e["dt"] is not None
        ]
    )
    if not plot_df.empty:
        fig_tl = px.scatter(
            plot_df,
            x="Timestamp",
            y="Category",
            color="Risk",
            color_discrete_map={k.title(): v for k, v in RISK_COLORS.items()},
            hover_data=["Event", "Actor", "Summary"],
        )
        fig_tl.update_traces(marker=dict(size=9, line=dict(width=1, color="#0B1120")))
        apply_plotly_dark_theme(fig_tl, height=320)
        st.plotly_chart(fig_tl, width="stretch")

    # Event Table + Clickable/Selectable Event Explorer
    col_tbl, col_det = st.columns([1.45, 1])
    with col_tbl:
        render_section_heading("Chronological Event Stream", "timeline", f"{len(filtered)} events")
        tl_df = pd.DataFrame(
            [
                {
                    "Event ID": e["event_uid"],
                    "Timestamp": e["timestamp"],
                    "Category": f"{e['category']} ({e['subtype']})",
                    "Actor": e["actor"],
                    "Target": e["counterparty"],
                    "Risk": e["risk_level"].upper(),
                    "Summary": e["summary"],
                }
                for e in filtered
            ]
        )
        st.dataframe(tl_df, width="stretch", hide_index=True, height=380)

    with col_det:
        render_section_heading("Event Evidence Inspector", "evidence", "Original record details")
        selected_uid = st.selectbox(
            "Select Event to Inspect",
            options=[e["event_uid"] for e in filtered],
            key="tl_selected_uid",
        )
        chosen = next((e for e in filtered if e["event_uid"] == selected_uid), None)
        if chosen:
            st.markdown(
                status_badge_html(chosen["event_uid"], "info")
                + " "
                + status_badge_html(chosen["risk_level"].upper(), chosen["risk_level"]),
                unsafe_allow_html=True,
            )
            st.markdown(f"**Timestamp:** {chosen['timestamp']}")
            st.markdown(f"**Source Table:** `{chosen['source_table']}` (ID #{chosen['record_id']})")
            st.markdown(f"**Actor:** {chosen['actor']}")
            st.markdown(f"**Counterparty / Target:** {chosen['counterparty']}")
            st.json(chosen["details"])


def render_network_page(engine, case_id: Optional[int]) -> None:
    """Render Intelligent Contact Relationship Mapping with interactive Plotly graph & dossier."""
    render_page_header(
        "Intelligent Contact Relationship Mapping",
        "Interactive communication network topology, centrality metrics, and contact dossiers.",
        icon_name="network",
    )

    f1, f2, f3, f4 = st.columns([1.1, 1.1, 1.1, 1.2])
    with f1:
        comm_type = st.selectbox(
            "Communication Channel",
            options=["all", "messages", "calls"],
            format_func=lambda v: {"all": "Messages & Calls", "messages": "Messages Only", "calls": "Calls Only"}[v],
            key="net_comm_type",
        )
    with f2:
        suspicious_only = st.checkbox("High/Critical Links Only", value=False, key="net_susp_only")
    with f3:
        max_nodes = st.slider("Max Graph Nodes", min_value=10, max_value=80, value=40, step=5, key="net_max_nodes")
    with f4:
        date_filter_on = st.checkbox("Filter by Date Window", value=False, key="net_date_on")

    start_str, end_str = None, None
    if date_filter_on:
        d1, d2 = st.columns(2)
        with d1:
            sd = st.date_input("Start Date", value=date(2025, 9, 29), key="net_start")
            start_str = f"{sd.isoformat()}T00:00:00"
        with d2:
            ed = st.date_input("End Date", value=date(2025, 10, 15), key="net_end")
            end_str = f"{ed.isoformat()}T23:59:59"

    with Session(engine) as session:
        net = build_contact_network(
            session,
            case_id=case_id,
            comm_type=comm_type,
            start_date=start_str,
            end_date=end_str,
            suspicious_only=suspicious_only,
        )

    if not net["nodes"]:
        render_empty_state("No Communication Connections", "Adjust channel or date filters to view network links.")
        return

    # KPI summary
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Network Nodes", len(net["nodes"]), "Unique communicators", "#3B82F6", "users")
    with k2:
        render_kpi_card("Communication Links", len(net["edges"]), "Active pairwise channels", "#06B6D4", "network")
    with k3:
        unreg = sum(1 for n in net["nodes"] if n["Registered"] == "Unregistered")
        render_kpi_card("Unregistered Numbers", unreg, "Not in device contacts", "#F59E0B", "alert")
    with k4:
        render_kpi_card("Network Anomalies", len(net["anomalies"]), "Flagged communication patterns", "#EF4444", "shield")

    if net["anomalies"]:
        with st.expander(f"Unusual Communication Pattern Alerts ({len(net['anomalies'])})", expanded=True):
            for anom in net["anomalies"][:10]:
                st.markdown(f"- {anom}")

    g_col, d_col = st.columns([1.45, 1])
    with g_col:
        render_section_heading("Interactive Relationship Graph", "network", "Red=High Risk | Cyan=Unregistered | Blue=Registered")
        fig_net = create_network_figure(net["graph"], max_nodes=max_nodes)
        st.plotly_chart(fig_net, width="stretch")

    with d_col:
        render_section_heading("Contact Dossier Explorer", "users", "Detailed contact profile")
        options = [n["Identifier"] for n in net["nodes"]]
        selected_ident = st.selectbox(
            "Select Contact / Phone Number",
            options=options,
            format_func=lambda ident: next(
                (f"{n['Contact Name']} ({n['Identifier']})" if n["Contact Name"] != n["Identifier"] else n["Identifier"]
                 for n in net["nodes"] if n["Identifier"] == ident),
                ident,
            ),
            key="net_selected_node",
        )
        node_info = next((n for n in net["nodes"] if n["Identifier"] == selected_ident), None)
        if node_info:
            st.markdown(
                status_badge_html(node_info["Registered"], "info" if node_info["Registered"] == "Yes" else "warning")
                + " "
                + status_badge_html(f"High-Risk: {node_info['High-Risk Events']}", "critical" if node_info["High-Risk Events"] > 0 else "low"),
                unsafe_allow_html=True,
            )
            st.markdown(f"**Name:** {node_info['Contact Name']}")
            st.markdown(f"**Identifier:** `{node_info['Identifier']}`")
            st.markdown(
                f"**Messages:** {node_info['Messages']} | **Calls:** {node_info['Calls']} | "
                f"**Call Time:** {node_info['Call Duration (s)']}s"
            )
            st.markdown(
                f"**Connections:** {node_info['Connections']} | **Degree Centrality:** {node_info['Centrality']} | "
                f"**Betweenness:** {node_info['Betweenness']}"
            )
            related_edges = [
                e for e in net["edges"] if e["Raw A"] == selected_ident or e["Raw B"] == selected_ident
            ]
            if related_edges:
                st.markdown("**Top Counterparties:**")
                st.dataframe(
                    pd.DataFrame(related_edges)[["Party A", "Party B", "Messages", "Calls", "High-Risk Events"]],
                    width="stretch",
                    hide_index=True,
                    height=240,
                )

    st.markdown("---")
    t1, t2 = st.tabs(["Top Communicating Contacts", "Pairwise Communication Channels"])
    with t1:
        st.dataframe(pd.DataFrame(net["nodes"]), width="stretch", hide_index=True, height=320)
    with t2:
        st.dataframe(
            pd.DataFrame(net["edges"]).drop(columns=["Raw A", "Raw B"]),
            width="stretch",
            hide_index=True,
            height=320,
        )
