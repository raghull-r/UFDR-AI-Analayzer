"""Reusable enterprise UI components for UFDR AI Analyzer."""

from __future__ import annotations

import html
from typing import Any, Dict, List, Optional

import streamlit as st

from ui.icons import get_svg_icon

TONE_STYLES = {
    "critical": ("rgba(239, 68, 68, 0.16)", "#EF4444", "rgba(239, 68, 68, 0.4)"),
    "high": ("rgba(245, 158, 11, 0.16)", "#F59E0B", "rgba(245, 158, 11, 0.4)"),
    "warning": ("rgba(245, 158, 11, 0.16)", "#F59E0B", "rgba(245, 158, 11, 0.4)"),
    "medium": ("rgba(6, 182, 212, 0.16)", "#06B6D4", "rgba(6, 182, 212, 0.4)"),
    "info": ("rgba(59, 130, 246, 0.16)", "#3B82F6", "rgba(59, 130, 246, 0.4)"),
    "low": ("rgba(34, 197, 94, 0.16)", "#22C55E", "rgba(34, 197, 94, 0.4)"),
    "success": ("rgba(34, 197, 94, 0.16)", "#22C55E", "rgba(34, 197, 94, 0.4)"),
    "verified": ("rgba(34, 197, 94, 0.16)", "#22C55E", "rgba(34, 197, 94, 0.4)"),
    "unknown": ("rgba(148, 163, 184, 0.14)", "#94A3B8", "rgba(148, 163, 184, 0.3)"),
    "neutral": ("rgba(148, 163, 184, 0.14)", "#94A3B8", "rgba(148, 163, 184, 0.3)"),
}


def status_badge_html(label: str, tone: str = "neutral") -> str:
    """Return HTML for a pill status/risk badge."""
    bg, fg, border = TONE_STYLES.get(tone.lower(), TONE_STYLES["neutral"])
    return (
        f'<span class="ufdr-badge" style="background:{bg};color:{fg};border-color:{border};">'
        f"{html.escape(label)}</span>"
    )


def render_brand_header(active_case_name: Optional[str] = None) -> None:
    """Render the sidebar corporate logo and active case badge."""
    logo_svg = get_svg_icon("brand", size=24, color="#3B82F6")
    case_line = (
        f'<div style="margin-top:8px;padding:6px 10px;background:#172033;border:1px solid rgba(148,163,184,0.16);'
        f'border-radius:8px;font-size:0.76rem;color:#94A3B8;">'
        f'<span style="color:#06B6D4;font-weight:600;">ACTIVE CASE:</span> {html.escape(active_case_name)}</div>'
        if active_case_name
        else ""
    )
    st.markdown(
        f"""
        <div style="padding: 4px 2px 12px 2px; border-bottom: 1px solid rgba(148,163,184,0.14); margin-bottom: 12px;">
            <div style="display:flex;align-items:center;gap:10px;">
                <div style="width:38px;height:38px;border-radius:10px;background:rgba(59,130,246,0.14);
                            border:1px solid rgba(59,130,246,0.35);display:flex;align-items:center;justify-content:center;">
                    {logo_svg}
                </div>
                <div>
                    <div style="font-size:0.98rem;font-weight:700;color:#F8FAFC;letter-spacing:-0.01em;">
                        UFDR AI Analyzer
                    </div>
                    <div style="font-size:0.72rem;color:#94A3B8;font-weight:500;">
                        Digital Forensics Platform
                    </div>
                </div>
            </div>
            {case_line}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_page_header(
    title: str,
    subtitle: str,
    icon_name: str = "dashboard",
    badge_text: Optional[str] = None,
    badge_tone: str = "info",
) -> None:
    """Render a consistent corporate page title banner."""
    icon_html = get_svg_icon(icon_name, size=22, color="#3B82F6")
    badge_html = status_badge_html(badge_text, badge_tone) if badge_text else ""
    st.markdown(
        f"""
        <div class="ufdr-page-header">
            <div style="display:flex;align-items:center;gap:14px;">
                <div style="width:42px;height:42px;border-radius:10px;background:rgba(59,130,246,0.12);
                            border:1px solid rgba(59,130,246,0.30);display:flex;align-items:center;justify-content:center;">
                    {icon_html}
                </div>
                <div>
                    <div class="ufdr-page-title">{html.escape(title)}</div>
                    <div class="ufdr-page-subtitle">{html.escape(subtitle)}</div>
                </div>
            </div>
            <div>{badge_html}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(
    label: str,
    value: Any,
    subtext: str = "",
    accent: str = "#3B82F6",
    icon_name: str = "shield",
) -> None:
    """Render an enterprise KPI metric card."""
    icon_svg = get_svg_icon(icon_name, size=16, color=accent)
    st.markdown(
        f"""
        <div class="ufdr-kpi-card" style="border-top: 2px solid {accent};">
            <div style="display:flex;justify-content:space-between;align-items:center;">
                <span class="ufdr-kpi-label">{html.escape(label)}</span>
                {icon_svg}
            </div>
            <div class="ufdr-kpi-value">{html.escape(str(value))}</div>
            <div class="ufdr-kpi-sub">{html.escape(subtext)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_section_heading(title: str, icon_name: str = "shield", subtitle: str = "") -> None:
    """Render a clean section heading with an icon."""
    icon_svg = get_svg_icon(icon_name, size=17, color="#06B6D4")
    sub_html = (
        f'<span style="font-size:0.8rem;color:#94A3B8;font-weight:400;margin-left:8px;">{html.escape(subtitle)}</span>'
        if subtitle
        else ""
    )
    st.markdown(
        f'<div class="ufdr-section-title">{icon_svg}<span>{html.escape(title)}</span>{sub_html}</div>',
        unsafe_allow_html=True,
    )


def render_alert_banner(tone: str, title: str, message: str) -> None:
    """Render a styled corporate alert banner."""
    bg, fg, border = TONE_STYLES.get(tone.lower(), TONE_STYLES["info"])
    st.markdown(
        f"""
        <div class="ufdr-alert" style="border-left: 3px solid {fg}; background:{bg}; border-color:{border};">
            <div style="font-weight:600;color:{fg};font-size:0.9rem;margin-bottom:2px;">{html.escape(title)}</div>
            <div style="color:#F8FAFC;font-size:0.85rem;">{html.escape(message)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_empty_state(title: str, description: str, command_hint: Optional[str] = None) -> None:
    """Render a clean empty-state card with optional actionable hint."""
    hint_html = (
        f'<div style="margin-top:10px;"><code style="background:#0B1120;color:#06B6D4;padding:5px 10px;'
        f'border-radius:6px;border:1px solid rgba(148,163,184,0.2);font-size:0.82rem;">'
        f"{html.escape(command_hint)}</code></div>"
        if command_hint
        else ""
    )
    icon_svg = get_svg_icon("search", size=28, color="#64748B")
    st.markdown(
        f"""
        <div class="ufdr-empty">
            <div style="margin-bottom:8px;">{icon_svg}</div>
            <div style="font-size:1rem;font-weight:600;color:#F8FAFC;margin-bottom:4px;">{html.escape(title)}</div>
            <div style="font-size:0.86rem;color:#94A3B8;max-width:520px;margin:0 auto;">{html.escape(description)}</div>
            {hint_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_finding_card(finding: Dict[str, Any]) -> None:
    """Render an evidence-backed finding summary row."""
    sev = finding.get("severity", "medium").lower()
    badge = status_badge_html(sev.upper(), sev)
    ref_badge = status_badge_html(finding.get("evidence_ref", ""), "info")
    st.markdown(
        f"""
        <div style="background:#172033;border:1px solid rgba(148,163,184,0.16);border-radius:10px;
                    padding:0.85rem 1rem;margin-bottom:0.65rem;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
                <div style="display:flex;align-items:center;gap:8px;">
                    {badge} {ref_badge}
                    <span style="font-weight:600;color:#F8FAFC;font-size:0.9rem;">{html.escape(finding.get('title', ''))}</span>
                </div>
                <span style="font-size:0.78rem;color:#94A3B8;">{html.escape(str(finding.get('timestamp', '')))}</span>
            </div>
            <div style="font-size:0.84rem;color:#F8FAFC;margin-bottom:4px;">{html.escape(finding.get('summary', '')[:240])}</div>
            <div style="font-size:0.78rem;color:#94A3B8;">
                <strong>Parties:</strong> {html.escape(str(finding.get('parties', '')))} &nbsp;|&nbsp;
                <strong>Basis:</strong> {html.escape(str(finding.get('explanation', '')))}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
