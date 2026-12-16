"""UFDR AI Analyzer — Enterprise Digital Forensics Investigation Platform."""

from __future__ import annotations

import os
from typing import Dict, List, Optional

import streamlit as st
from sqlmodel import Session, select

from ai_analyzer import AIAnalyzer
from forensic_analytics import get_dashboard_metrics, search_all_evidence
from models import Call, Case, Contact, MediaFile, Message, ensure_schema, get_engine
from ui.components import render_brand_header, status_badge_html
from ui.pages_primary import (
    render_case_management_page,
    render_dashboard_page,
    render_evidence_explorer_page,
    render_network_page,
    render_timeline_page,
)
from ui.pages_secondary import (
    render_ai_assistant_page,
    render_keyword_intelligence_page,
    render_media_explorer_page,
    render_reports_page,
    render_settings_page,
)
from ui.theme import inject_corporate_theme

NAV_ITEMS = [
    ("dashboard", "Dashboard"),
    ("cases", "Case Management"),
    ("evidence", "Evidence Explorer"),
    ("timeline", "Timeline Analysis"),
    ("network", "Network Analysis"),
    ("ai", "AI Investigation Assistant"),
    ("media", "Media Explorer"),
    ("search", "Keyword Intelligence"),
    ("reports", "Investigation Reports"),
    ("settings", "Settings"),
]


class UFDRInterface:
    """Compatibility & data facade for UFDR AI Analyzer."""

    def __init__(self, runtime_api_key: Optional[str] = None, model_name: Optional[str] = None):
        self.ai_analyzer = AIAnalyzer(runtime_api_key=runtime_api_key, model_name=model_name)
        self.analysis_file = "analysis.txt"
        self.db_file = os.getenv("UFDR_DB_PATH", "ufdr.db")
        self.engine = get_engine()
        ensure_schema(self.engine)

    def get_database_stats(self, case_id: Optional[int] = None) -> Dict[str, int]:
        with Session(self.engine) as session:
            counts = get_dashboard_metrics(session, case_id)["counts"]
            return {
                "messages": counts["messages"],
                "calls": counts["calls"],
                "contacts": counts["contacts"],
                "media_files": counts["media"],
            }

    def comprehensive_word_search(
        self, search_term: str, case_sensitive: bool = False, exact_match: bool = False
    ) -> Dict[str, List[Dict]]:
        with Session(self.engine) as session:
            rows = search_all_evidence(
                session,
                search_term=search_term,
                case_sensitive=case_sensitive,
                exact_match=exact_match,
            )
        grouped: Dict[str, List[Dict]] = {"messages": [], "calls": [], "contacts": [], "media": []}
        cat_map = {"Message": "messages", "Call": "calls", "Contact": "contacts", "Media": "media"}
        for r in rows:
            key = cat_map.get(r["category"])
            if key:
                grouped[key].append(r)
        return grouped


def _resolve_active_case(engine) -> tuple[Optional[int], Optional[Case], List[Case]]:
    with Session(engine) as session:
        cases = session.exec(select(Case).order_by(Case.id.desc())).all()
    if not cases:
        return None, None, []

    saved_id = st.session_state.get("active_case_id")
    active = next((c for c in cases if c.id == saved_id), cases[0])
    st.session_state["active_case_id"] = active.id
    return active.id, active, cases


def main() -> None:
    st.set_page_config(
        page_title="UFDR AI Analyzer | Digital Forensics Platform",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_corporate_theme()

    runtime_key = st.session_state.get("runtime_gemini_key")
    runtime_model = st.session_state.get("runtime_gemini_model")
    interface = UFDRInterface(runtime_api_key=runtime_key, model_name=runtime_model)
    engine = interface.engine

    case_id, active_case, all_cases = _resolve_active_case(engine)
    if "active_nav" not in st.session_state:
        st.session_state["active_nav"] = "dashboard"

    with st.sidebar:
        render_brand_header(active_case.case_name if active_case else None)

        if len(all_cases) > 1:
            selected_cid = st.selectbox(
                "Active Case",
                options=[c.id for c in all_cases],
                index=[c.id for c in all_cases].index(case_id) if case_id in [c.id for c in all_cases] else 0,
                format_func=lambda cid: next((c.case_name for c in all_cases if c.id == cid), f"Case #{cid}"),
                key="sidebar_case_selector",
            )
            if selected_cid != case_id:
                st.session_state["active_case_id"] = selected_cid
                st.rerun()

        st.markdown(
            '<div style="font-size:0.72rem;font-weight:600;color:#64748B;text-transform:uppercase;'
            'letter-spacing:0.06em;margin:8px 0 6px 4px;">Investigation Modules</div>',
            unsafe_allow_html=True,
        )

        for key, label in NAV_ITEMS:
            is_active = st.session_state["active_nav"] == key
            if st.button(
                label,
                key=f"nav_{key}",
                type="primary" if is_active else "secondary",
                width="stretch",
            ):
                st.session_state["active_nav"] = key
                st.rerun()

        st.markdown("---")
        stats = interface.get_database_stats(case_id)
        db_badge = status_badge_html("DB Ready", "success") if sum(stats.values()) > 0 else status_badge_html("DB Empty", "warning")
        ai_badge = status_badge_html("AI Online", "success") if interface.ai_analyzer.is_available() else status_badge_html("AI Offline", "warning")
        st.markdown(
            f'<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px;">{db_badge}{ai_badge}</div>',
            unsafe_allow_html=True,
        )
        st.caption(
            f"Messages: {stats.get('messages', 0)} | Calls: {stats.get('calls', 0)} | "
            f"Contacts: {stats.get('contacts', 0)} | Media: {stats.get('media_files', 0)}"
        )

    active_nav = st.session_state["active_nav"]

    if active_nav == "dashboard":
        render_dashboard_page(engine, case_id, active_case)
    elif active_nav == "cases":
        render_case_management_page(engine, case_id, active_case)
    elif active_nav == "evidence":
        render_evidence_explorer_page(engine, case_id)
    elif active_nav == "timeline":
        render_timeline_page(engine, case_id)
    elif active_nav == "network":
        render_network_page(engine, case_id)
    elif active_nav == "ai":
        render_ai_assistant_page(engine, case_id, interface.ai_analyzer)
    elif active_nav == "media":
        render_media_explorer_page(engine, case_id, interface.ai_analyzer)
    elif active_nav == "search":
        render_keyword_intelligence_page(engine, case_id)
    elif active_nav == "reports":
        render_reports_page(engine, case_id, interface.ai_analyzer)
    elif active_nav == "settings":
        render_settings_page(engine, case_id, interface.ai_analyzer)


if __name__ == "__main__":
    main()
