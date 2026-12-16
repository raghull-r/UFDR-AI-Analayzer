"""Secondary investigation pages: AI Assistant, Media Explorer, Keyword Intelligence, Reports, Settings."""

from __future__ import annotations

import html
import json
import os
from datetime import date
from typing import Any, Dict, List, Optional

import pandas as pd
import streamlit as st
from sqlmodel import Session, select

from ai_analyzer import AIAnalyzer
from forensic_analytics import (
    compute_suspicious_findings,
    find_duplicate_media,
    get_dashboard_metrics,
    highlight_text_safe,
    score_dataset_forensics,
    search_all_evidence,
)
from forensic_integrity import log_audit_event
from models import MediaFile, Message, ReportRecord
from preanalyzer import UFDRPreAnalyzer
from report_generator import (
    build_report_payload,
    generate_findings_csv_bytes,
    save_report_and_record,
)
from ui.components import (
    render_alert_banner,
    render_empty_state,
    render_kpi_card,
    render_page_header,
    render_section_heading,
    status_badge_html,
)


def render_ai_assistant_page(engine, case_id: Optional[int], ai_analyzer: AIAnalyzer) -> None:
    """Render conversational AI Investigation Assistant with grounded citations and offline fallback."""
    ai_online = ai_analyzer.is_available()
    render_page_header(
        "AI Investigation Assistant",
        "Evidence-grounded natural-language forensic analysis powered by Google Gemini.",
        icon_name="ai",
        badge_text="Gemini Online" if ai_online else "Offline Mode",
        badge_tone="success" if ai_online else "warning",
    )

    if not ai_online:
        render_alert_banner(
            "warning",
            "Gemini AI Engine Offline",
            "No valid API key is currently active. Configure GEMINI_API_KEY in your environment or enter a session key in Settings. "
            "You can still use deterministic offline evidence matching below.",
        )

    if "ai_chat_history" not in st.session_state:
        st.session_state["ai_chat_history"] = []

    # Suggested forensic questions
    suggested = [
        "What suspicious activities and illicit communications are present?",
        "Who are the primary suspects and unregistered contacts of concern?",
        "Summarize drug, contraband, or document fraud indicators with message IDs.",
        "Are there any operational security (OpSec) or evasion warnings?",
        "What timeline correlations exist around the recorded incident alerts?",
        "What immediate investigative next steps should be prioritized?",
    ]

    with st.expander("Suggested Investigation Prompts", expanded=True):
        cols = st.columns(3)
        for idx, prompt_text in enumerate(suggested):
            with cols[idx % 3]:
                if st.button(prompt_text, key=f"ai_suggest_{idx}", width="stretch"):
                    st.session_state["ai_pending_prompt"] = prompt_text

    # Chat history rendering
    for msg in st.session_state["ai_chat_history"]:
        if msg["role"] == "user":
            st.markdown(
                f'<div class="ufdr-chat-user"><strong>Investigator:</strong> {html.escape(msg["content"])}</div>',
                unsafe_allow_html=True,
            )
        else:
            st.markdown(f'<div class="ufdr-chat-assistant">', unsafe_allow_html=True)
            st.markdown(msg["content"])
            st.markdown("</div>", unsafe_allow_html=True)
            if msg.get("evidence_snapshot"):
                with st.expander("Inspect Grounded Evidence Context Used for This Response"):
                    st.text(msg["evidence_snapshot"][:6000])

    # Input row
    default_q = st.session_state.pop("ai_pending_prompt", "")
    user_query = st.text_area(
        "Ask an investigation question",
        value=default_q,
        height=90,
        placeholder="e.g., Which contacts discussed cash drops or fake IDs, and when did they communicate?",
        key="ai_query_input",
    )

    b1, b2, _ = st.columns([1.2, 1, 3])
    run_clicked = b1.button("Analyze Evidence", type="primary", disabled=not user_query.strip(), key="ai_send_btn")
    if b2.button("Clear History", key="ai_clear_btn"):
        st.session_state["ai_chat_history"] = []
        st.rerun()

    if run_clicked and user_query.strip():
        query_clean = user_query.strip()
        with st.spinner("Correlating database records and running forensic analysis..."):
            with Session(engine) as session:
                evidence_ctx = ai_analyzer.build_grounded_evidence_context(
                    session,
                    user_query=query_clean,
                    case_id=case_id,
                )
                if ai_online:
                    answer = ai_analyzer.investigate_with_evidence(
                        query_clean,
                        evidence_ctx,
                        chat_history=st.session_state["ai_chat_history"],
                    )
                else:
                    # Deterministic offline evidence-grounded response
                    findings = compute_suspicious_findings(session, case_id)[:8]
                    lines = [
                        "**Offline Deterministic Evidence Summary** *(AI engine offline; showing verified database matches)*\n",
                        "**Verified Evidence:**",
                    ]
                    for f in findings:
                        lines.append(
                            f"- `{f['evidence_ref']}` [{f['timestamp']}] ({f['severity'].upper()}) "
                            f"{f['parties']}: {f['summary']} *(Basis: {f['explanation']})*"
                        )
                    answer = "\n".join(lines)

                log_audit_event(
                    session,
                    action="AI Investigation Query",
                    category="ai_query",
                    target=query_clean[:120],
                    details=f"Mode={'Gemini' if ai_online else 'Offline'}",
                    case_id=case_id,
                )

        st.session_state["ai_chat_history"].append({"role": "user", "content": query_clean})
        st.session_state["ai_chat_history"].append(
            {
                "role": "assistant",
                "content": answer,
                "evidence_snapshot": evidence_ctx,
            }
        )
        st.rerun()


def render_media_explorer_page(engine, case_id: Optional[int], ai_analyzer: AIAnalyzer) -> None:
    """Render improved Media Investigation Explorer with metadata, duplicates, and evidence links."""
    render_page_header(
        "Media Investigation Explorer",
        "Inspect extracted images and videos, cryptographic hashes, EXIF metadata, and duplicates.",
        icon_name="media",
    )

    with Session(engine) as session:
        stmt = select(MediaFile)
        if case_id is not None:
            stmt = stmt.where(MediaFile.case_id == case_id)
        media_rows = session.exec(stmt).all()
        duplicates = find_duplicate_media(session, case_id)

    if not media_rows:
        render_empty_state(
            "No Media Files Indexed",
            "Import a UFDR folder containing media/images or media/videos to inspect multimedia artifacts.",
        )
        return

    # KPI Row
    img_count = sum(1 for m in media_rows if m.file_type == "image")
    vid_count = sum(1 for m in media_rows if m.file_type == "video")
    flagged_count = sum(1 for m in media_rows if (m.risk_level or "").lower() in {"high", "critical"})

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Total Media", len(media_rows), "Indexed multimedia artifacts", "#3B82F6", "media")
    with k2:
        render_kpi_card("Images", img_count, "JPEG / PNG / GIF / BMP", "#06B6D4", "media")
    with k3:
        render_kpi_card("Videos / Placeholders", vid_count, "Video evidence files", "#22C55E", "media")
    with k4:
        render_kpi_card("Duplicate Groups", len(duplicates), f"{flagged_count} flagged media items", "#F59E0B", "shield")

    if duplicates:
        with st.expander(f"Duplicate Media Detected ({len(duplicates)} SHA-256 hash matches)", expanded=False):
            st.dataframe(pd.DataFrame(duplicates), width="stretch", hide_index=True)

    # Optional AI Vision analysis button
    unanalyzed_imgs = [m for m in media_rows if m.file_type == "image" and not m.ai_description]
    if unanalyzed_imgs and ai_analyzer.is_available():
        if st.button(f"Analyze {min(10, len(unanalyzed_imgs))} Unanalyzed Images with Gemini Vision", key="media_ai_batch"):
            with st.spinner("Running Gemini Vision inspection on images..."):
                with Session(engine) as session:
                    for mf_ref in unanalyzed_imgs[:10]:
                        mf = session.get(MediaFile, mf_ref.id)
                        if mf and mf.file_path and os.path.isfile(mf.file_path):
                            res = ai_analyzer.analyze_image(mf.file_path)
                            mf.ai_description = res["ai_description"]
                            mf.detected_objects = res["detected_objects"]
                            mf.contains_text = res["contains_text"]
                            mf.faces_detected = res["faces_detected"]
                            mf.risk_level = res["risk_level"]
                            mf.tags = res["tags"]
                            session.add(mf)
                    session.commit()
            st.success("Batch image analysis complete.")
            st.rerun()

    # Filters
    f1, f2, f3, f4 = st.columns([2, 1, 1, 1])
    with f1:
        q_media = st.text_input("Search media", placeholder="Filename, SHA-256, OCR text, tags...", key="med_q")
    with f2:
        mtypes = sorted({m.file_type or "unknown" for m in media_rows})
        sel_mtypes = st.multiselect("Media Type", options=mtypes, default=mtypes, key="med_types")
    with f3:
        mrisks = sorted({(m.risk_level or "unknown").lower() for m in media_rows})
        sel_mrisks = st.multiselect("Risk Level", options=mrisks, default=mrisks, key="med_risks")
    with f4:
        linked_only = st.checkbox("Linked to Messages Only", value=False, key="med_linked")

    filtered = [
        m
        for m in media_rows
        if (m.file_type or "unknown") in sel_mtypes
        and (m.risk_level or "unknown").lower() in sel_mrisks
        and (not linked_only or m.message_id is not None)
        and (
            not q_media
            or q_media.lower()
            in f"{m.filename} {m.ai_description} {m.contains_text} {m.detected_objects} {m.tags} {m.sha256_hash}".lower()
        )
    ]

    if not filtered:
        render_empty_state("No Media Matches Filters", "Adjust filters or search terms.")
        return

    view_mode = st.radio(
        "View Mode",
        ["Gallery View", "Detailed List", "Metadata Table"],
        horizontal=True,
        key="med_view",
    )

    if view_mode == "Metadata Table":
        df_med = pd.DataFrame(
            [
                {
                    "Ref": f"MEDIA #{m.id}",
                    "Filename": m.filename,
                    "Type": m.file_type,
                    "Size (KB)": round((m.file_size or 0) / 1024, 1) if m.file_size else 0,
                    "Resolution": f"{m.width}x{m.height}" if m.width and m.height else "N/A",
                    "SHA-256": m.sha256_hash or "N/A",
                    "Linked Msg": f"MSG #{m.message_id}" if m.message_id else "-",
                    "Risk": (m.risk_level or "unknown").upper(),
                }
                for m in filtered
            ]
        )
        st.dataframe(df_med, width="stretch", hide_index=True, height=420)
        return

    if view_mode == "Gallery View":
        imgs = [m for m in filtered if m.file_type == "image"]
        if not imgs:
            st.info("No images match the current filters.")
        for i in range(0, len(imgs), 3):
            cols = st.columns(3)
            for col, mf in zip(cols, imgs[i : i + 3]):
                with col:
                    if mf.file_path and os.path.isfile(mf.file_path):
                        st.image(mf.file_path, caption=f"{mf.filename} (MEDIA #{mf.id})", width="stretch")
                    else:
                        st.warning(f"File missing on disk: {mf.filename}")
                    with st.expander(f"Metadata & Evidence Ref — {mf.filename}"):
                        st.markdown(
                            status_badge_html((mf.risk_level or "unknown").upper(), mf.risk_level or "unknown"),
                            unsafe_allow_html=True,
                        )
                        st.markdown(f"**Size:** {(mf.file_size or 0):,} bytes | **MIME:** {mf.mime_type or 'N/A'}")
                        if mf.width and mf.height:
                            st.markdown(f"**Dimensions:** {mf.width} x {mf.height} px")
                        st.markdown(f"**SHA-256:** `{mf.sha256_hash or 'N/A'}`")
                        if mf.message_id:
                            st.markdown(f"**Evidence Link:** Attached to `MSG #{mf.message_id}`")
                        if mf.ai_description:
                            st.markdown(f"**AI Description:** {mf.ai_description}")
                        if mf.exif_json:
                            st.markdown("**EXIF Metadata:**")
                            st.json(json.loads(mf.exif_json))
    else:
        for mf in filtered:
            with st.expander(f"MEDIA #{mf.id} | {mf.filename} ({mf.file_type}) | Risk: {(mf.risk_level or 'unknown').upper()}"):
                c1, c2 = st.columns([1, 2])
                with c1:
                    if mf.file_type == "image" and mf.file_path and os.path.isfile(mf.file_path):
                        st.image(mf.file_path, width=220)
                    elif mf.file_type == "video" and mf.file_path and os.path.isfile(mf.file_path) and mf.file_path.endswith(".txt"):
                        with open(mf.file_path, "r", encoding="utf-8", errors="replace") as f:
                            st.code(f.read(), language=None)
                with c2:
                    st.markdown(f"**Path:** `{mf.file_path}`")
                    st.markdown(f"**SHA-256:** `{mf.sha256_hash or 'N/A'}`")
                    st.markdown(f"**Size:** {(mf.file_size or 0):,} bytes | **Modified:** {mf.modified_time or 'N/A'}")
                    st.markdown(f"**Dimensions:** {f'{mf.width}x{mf.height}' if mf.width and mf.height else 'Unavailable'}")
                    st.markdown(f"**Linked Message:** {f'MSG #{mf.message_id}' if mf.message_id else 'None'}")
                    if mf.ai_description:
                        st.markdown(f"**AI Analysis:** {mf.ai_description}")
                    if mf.contains_text:
                        st.markdown(f"**Extracted Text:** `{mf.contains_text}`")
                    if mf.exif_json:
                        st.json(json.loads(mf.exif_json))


def render_keyword_intelligence_page(engine, case_id: Optional[int]) -> None:
    """Render Global Evidence Search & Keyword Intelligence with highlighting and CSV export."""
    render_page_header(
        "Keyword Intelligence & Global Search",
        "Search across messages, calls, contacts, media, locations, Wi-Fi logs, and incidents.",
        icon_name="search",
    )

    c1, c2, c3 = st.columns([3, 1, 1])
    with c1:
        query = st.text_input(
            "Global Evidence Search",
            placeholder="Search keywords, phone numbers, names, SSIDs, or leave blank with filters...",
            key="kw_query",
        )
    with c2:
        case_sens = st.checkbox("Case Sensitive", value=False, key="kw_case")
    with c3:
        exact = st.checkbox("Exact Word", value=False, key="kw_exact")

    # Quick keyword chips
    quick_terms = ["cash", "weed", "fake", "burner", "meetup", "USB", "+919", "do not bring"]
    q_cols = st.columns(len(quick_terms))
    for col, term in zip(q_cols, quick_terms):
        if col.button(term, key=f"kw_chip_{term}", width="stretch"):
            st.session_state["kw_selected_chip"] = term

    if "kw_selected_chip" in st.session_state and not query:
        query = st.session_state.pop("kw_selected_chip")

    with st.expander("Advanced Search Filters", expanded=True):
        f1, f2, f3, f4 = st.columns([1.3, 1.2, 1.2, 1.3])
        with f1:
            all_cats = ["Message", "Call", "Contact", "Media", "Incident", "Location", "Wi-Fi"]
            sel_cats = st.multiselect("Evidence Categories", options=all_cats, default=all_cats, key="kw_cats")
        with f2:
            all_risks = ["critical", "high", "medium", "low", "unknown"]
            sel_risks = st.multiselect("Risk Levels", options=all_risks, default=all_risks, key="kw_risks")
        with f3:
            contact_filter = st.text_input("Contact / Phone Filter", placeholder="e.g. +91981...", key="kw_contact")
        with f4:
            use_dates = st.checkbox("Filter by Date Range", value=False, key="kw_use_dates")
            s_date, e_date = None, None
            if use_dates:
                dr = st.date_input("Date Range", value=(date(2025, 9, 29), date(2025, 10, 15)), key="kw_dates")
                if isinstance(dr, (tuple, list)) and len(dr) == 2:
                    s_date = f"{dr[0].isoformat()}T00:00:00"
                    e_date = f"{dr[1].isoformat()}T23:59:59"

    if not query and len(sel_cats) == len(all_cats) and len(sel_risks) == len(all_risks) and not contact_filter and not use_dates:
        render_empty_state(
            "Enter a Keyword or Select a Filter",
            "Type a search term above, click a quick keyword chip, or narrow by category, risk level, contact, or date.",
        )
        return

    with Session(engine) as session:
        results = search_all_evidence(
            session,
            search_term=query.strip(),
            case_sensitive=case_sens,
            exact_match=exact,
            categories=sel_cats,
            risk_levels=sel_risks,
            contact_filter=contact_filter,
            start_date=s_date,
            end_date=e_date,
            case_id=case_id,
        )

    col_stat, col_dl = st.columns([3, 1])
    with col_stat:
        st.markdown(f"**Matched Evidence Records:** {len(results)}")
    with col_dl:
        if results:
            csv_bytes = pd.DataFrame(results).to_csv(index=False).encode("utf-8")
            st.download_button(
                "Export Results CSV",
                data=csv_bytes,
                file_name="ufdr_search_results.csv",
                mime="text/csv",
                width="stretch",
            )

    if not results:
        render_empty_state("No Matching Evidence Found", "Try broader terms or adjust the category/risk filters.")
        return

    for row in results[:100]:
        badge_cat = status_badge_html(row["category"], "info")
        badge_ref = status_badge_html(row["record_ref"], "neutral")
        badge_risk = status_badge_html(row["risk_level"].upper(), row["risk_level"])
        highlighted = highlight_text_safe(row["content"], query.strip(), case_sens)
        st.markdown(
            f"""
            <div style="background:#172033;border:1px solid rgba(148,163,184,0.16);border-radius:10px;
                        padding:0.85rem 1rem;margin-bottom:0.6rem;">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
                    <div style="display:flex;align-items:center;gap:6px;">
                        {badge_risk} {badge_cat} {badge_ref}
                        <span style="font-size:0.84rem;font-weight:600;color:#F8FAFC;">{html.escape(row['parties'])}</span>
                    </div>
                    <span style="font-size:0.78rem;color:#94A3B8;">{html.escape(row['timestamp'])}</span>
                </div>
                <div style="font-size:0.86rem;color:#F8FAFC;line-height:1.45;margin-bottom:4px;">{highlighted}</div>
                <div style="font-size:0.76rem;color:#94A3B8;">
                    Matched in: <strong>{html.escape(row['matched_fields'])}</strong> &nbsp;|&nbsp; {html.escape(row['extra'])}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    if len(results) > 100:
        st.info(f"Showing top 100 of {len(results)} results. Export CSV to view all matching records.")


def render_reports_page(engine, case_id: Optional[int], ai_analyzer: AIAnalyzer) -> None:
    """Render Investigation Reports generation, live preview, PDF/CSV export, and history."""
    render_page_header(
        "Investigation Reports & Exports",
        "Generate court-ready forensic PDF reports and CSV datasets separating facts from AI interpretation.",
        icon_name="reports",
    )

    c1, c2 = st.columns([2, 1])
    with c1:
        report_title = st.text_input(
            "Report Title",
            value="UFDR Digital Forensic Investigation Report",
            key="rep_title",
        )
    with c2:
        include_ai = st.checkbox(
            "Include AI Executive Summary",
            value=ai_analyzer.is_available(),
            disabled=not ai_analyzer.is_available(),
            key="rep_include_ai",
        )

    b1, b2 = st.columns([1.2, 1.2])
    if b1.button("Generate Report Preview", key="rep_preview_btn", width="stretch"):
        with st.spinner("Compiling verified evidence, integrity checks, and analytics..."):
            with Session(engine) as session:
                payload = build_report_payload(
                    session,
                    case_id=case_id,
                    ai_analyzer=ai_analyzer if include_ai else None,
                    include_ai_summary=include_ai,
                    title=report_title.strip() or None,
                )
            st.session_state["report_preview_payload"] = payload

    if b2.button("Build & Save PDF + CSV Report", type="primary", key="rep_save_btn", width="stretch"):
        with st.spinner("Rendering forensic PDF and CSV exports..."):
            with Session(engine) as session:
                payload = build_report_payload(
                    session,
                    case_id=case_id,
                    ai_analyzer=ai_analyzer if include_ai else None,
                    include_ai_summary=include_ai,
                    title=report_title.strip() or None,
                )
                rec = save_report_and_record(session, payload)
                st.session_state["report_preview_payload"] = payload
                st.session_state["last_saved_report_id"] = rec.id
        st.success(f"Report saved: {rec.file_path} and {rec.csv_path}")

    payload = st.session_state.get("report_preview_payload")
    if payload:
        st.markdown("---")
        render_section_heading("Report Preview", "reports", payload["generated_at"])
        p1, p2, p3 = st.columns(3)
        p1.metric("Total Evidence Records", payload["metrics"]["counts"]["total_records"])
        p2.metric("Flagged Findings", len(payload["findings"]))
        p3.metric("Integrity Status", payload["integrity"]["overall_status"].upper())

        with st.expander("1. Verified Evidence & Flagged Records", expanded=True):
            if payload["findings"]:
                st.dataframe(pd.DataFrame(payload["findings"]), width="stretch", hide_index=True, height=260)
            else:
                st.info("No high/critical findings.")

        with st.expander("2. Analytical Observations (Timeline Sequences & Contact Network)"):
            st.markdown("**Chronological Sequences:**")
            for s in payload["sequences"][:8]:
                st.markdown(f"- [{s['severity'].upper()}] {s['description']}")
            st.markdown("**Top Contacts:**")
            if payload["top_contacts"]:
                st.dataframe(pd.DataFrame(payload["top_contacts"][:10]), width="stretch", hide_index=True)

        with st.expander("3. Investigation Conclusion & AI-Generated Interpretation"):
            st.markdown("**Verified Conclusion:**")
            st.write(payload["conclusion"])
            st.markdown("**AI-Generated Interpretation (Advisory Only):**")
            st.write(payload["ai_interpretation"])

        # Direct CSV download from preview
        st.download_button(
            "Download Flagged Findings (CSV)",
            data=generate_findings_csv_bytes(payload["findings"]),
            file_name="ufdr_flagged_findings.csv",
            mime="text/csv",
        )

    st.markdown("---")
    render_section_heading("Report Generation History", "shield", "Previously exported PDF and CSV files")
    with Session(engine) as session:
        history = session.exec(select(ReportRecord).order_by(ReportRecord.id.desc())).all()

    if history:
        for rec in history[:15]:
            with st.expander(f"#{rec.id} | {rec.title} ({rec.generated_at})"):
                st.markdown(f"**Summary:** {rec.summary_excerpt or '-'}")
                d1, d2 = st.columns(2)
                if rec.file_path and os.path.isfile(rec.file_path):
                    with open(rec.file_path, "rb") as pf:
                        d1.download_button(
                            "Download PDF Report",
                            data=pf.read(),
                            file_name=os.path.basename(rec.file_path),
                            mime="application/pdf",
                            key=f"dl_pdf_{rec.id}",
                        )
                if rec.csv_path and os.path.isfile(rec.csv_path):
                    with open(rec.csv_path, "rb") as cf:
                        d2.download_button(
                            "Download Findings CSV",
                            data=cf.read(),
                            file_name=os.path.basename(rec.csv_path),
                            mime="text/csv",
                            key=f"dl_csv_{rec.id}",
                        )
    else:
        st.info("No reports have been generated yet.")


def render_settings_page(engine, case_id: Optional[int], ai_analyzer: AIAnalyzer) -> None:
    """Render secure Settings & System Diagnostics page (never exposes API keys)."""
    render_page_header(
        "Platform Settings & Diagnostics",
        "Manage Gemini AI runtime credentials, model selection, bulk pre-analysis, and database health.",
        icon_name="settings",
    )

    col1, col2 = st.columns(2)
    with col1:
        render_section_heading("AI Service Configuration", "ai", "Keys are never displayed in the UI")
        st.markdown(f"**Active Key Source:** `{ai_analyzer.get_key_source()}`")
        st.markdown(f"**AI Status:** {'Connected' if ai_analyzer.is_available() else 'Offline'}")

        session_key = st.text_input(
            "Session Gemini API Key (optional runtime override)",
            type="password",
            placeholder="Stored only in server session memory",
            key="settings_runtime_key_input",
        )
        model_choice = st.selectbox(
            "Gemini Model",
            options=["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"],
            index=0,
            key="settings_model_select",
        )

        b1, b2 = st.columns(2)
        if b1.button("Apply Runtime Settings", type="primary", key="settings_apply_btn"):
            if session_key.strip():
                st.session_state["runtime_gemini_key"] = session_key.strip()
            st.session_state["runtime_gemini_model"] = model_choice
            st.success("Runtime AI settings updated for this session.")
            st.rerun()

        if b2.button("Test AI Connection", key="settings_test_btn"):
            with st.spinner("Testing Gemini API connectivity..."):
                res = ai_analyzer.test_connection()
            if res.get("connected"):
                st.success(f"{res['message']} (Latency: {res.get('response_time', 'N/A')})")
            else:
                st.error(f"{res.get('error')} — {res.get('suggestion')}")

    with col2:
        render_section_heading("Database & Pre-Analyzer Tools", "evidence", "System diagnostics")
        with Session(engine) as session:
            metrics = get_dashboard_metrics(session, case_id)
        counts = metrics["counts"]
        st.json(
            {
                "database_engine": str(engine.url),
                "analysis_txt_present": os.path.isfile("analysis.txt"),
                "records": counts,
            }
        )

        if st.button("Run Bulk AI Pre-Analyzer (Text Data)", disabled=not ai_analyzer.is_available(), key="settings_preanalyze"):
            with st.spinner("Running UFDR Pre-Analyzer (text data)..."):
                pa = UFDRPreAnalyzer()
                pa.ai_analyzer = ai_analyzer
                ok = pa.run_complete_analysis(skip_images=True, interactive=False)
            if ok:
                st.success("analysis.txt generated successfully.")
            else:
                st.error("Pre-analyzer failed. Check AI configuration.")

        if st.button("Re-score Records (Deterministic Rules)", key="settings_rescore"):
            with Session(engine) as session:
                res = score_dataset_forensics(session, case_id=case_id, overwrite_ai=False)
            st.success(f"Scored {res['messages_scored']} messages and {res['calls_scored']} calls.")
