"""Corporate dark-mode CSS design system and Plotly theme configuration."""

from __future__ import annotations

import plotly.graph_objects as go
import streamlit as st

PALETTE = {
    "bg_primary": "#0B1120",
    "bg_secondary": "#111827",
    "bg_card": "#172033",
    "accent_primary": "#3B82F6",
    "accent_secondary": "#06B6D4",
    "success": "#22C55E",
    "warning": "#F59E0B",
    "critical": "#EF4444",
    "text_primary": "#F8FAFC",
    "text_secondary": "#94A3B8",
    "border": "rgba(148, 163, 184, 0.16)",
}


def inject_corporate_theme() -> None:
    """Inject enterprise dark-theme styling across all Streamlit widgets and containers."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

        :root {
            --ufdr-bg-primary: #0B1120;
            --ufdr-bg-secondary: #111827;
            --ufdr-bg-card: #172033;
            --ufdr-accent: #3B82F6;
            --ufdr-cyan: #06B6D4;
            --ufdr-success: #22C55E;
            --ufdr-warning: #F59E0B;
            --ufdr-critical: #EF4444;
            --ufdr-text: #F8FAFC;
            --ufdr-muted: #94A3B8;
            --ufdr-border: rgba(148, 163, 184, 0.16);
        }

        html, body, [class*="css"], .stApp {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif !important;
            background-color: var(--ufdr-bg-primary) !important;
            color: var(--ufdr-text) !important;
        }

        /* Main content area */
        .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
            background-color: var(--ufdr-bg-primary) !important;
        }

        [data-testid="stHeader"] {
            background-color: rgba(11, 17, 32, 0.85) !important;
            backdrop-filter: blur(8px);
            border-bottom: 1px solid var(--ufdr-border);
        }

        .block-container {
            padding-top: 1.5rem !important;
            padding-bottom: 2.5rem !important;
            max-width: 1440px !important;
        }

        /* Sidebar */
        [data-testid="stSidebar"] {
            background-color: var(--ufdr-bg-secondary) !important;
            border-right: 1px solid var(--ufdr-border) !important;
        }
        [data-testid="stSidebar"] * {
            color: var(--ufdr-text);
        }

        /* Sidebar navigation buttons */
        [data-testid="stSidebar"] div.stButton > button {
            width: 100%;
            justify-content: flex-start !important;
            text-align: left !important;
            background-color: transparent !important;
            color: var(--ufdr-muted) !important;
            border: 1px solid transparent !important;
            border-radius: 8px !important;
            padding: 0.55rem 0.85rem !important;
            font-size: 0.88rem !important;
            font-weight: 500 !important;
            transition: all 0.16s ease !important;
            margin-bottom: 2px !important;
        }
        [data-testid="stSidebar"] div.stButton > button:hover {
            background-color: rgba(59, 130, 246, 0.10) !important;
            color: var(--ufdr-text) !important;
            border-color: rgba(59, 130, 246, 0.25) !important;
        }
        [data-testid="stSidebar"] div.stButton > button[kind="primary"] {
            background-color: rgba(59, 130, 246, 0.16) !important;
            color: #FFFFFF !important;
            border: 1px solid rgba(59, 130, 246, 0.45) !important;
            border-left: 3px solid #3B82F6 !important;
            font-weight: 600 !important;
        }

        /* Primary & secondary buttons in main view */
        [data-testid="stMain"] div.stButton > button,
        [data-testid="stMain"] div.stDownloadButton > button {
            border-radius: 8px !important;
            font-weight: 500 !important;
            font-size: 0.875rem !important;
            transition: all 0.16s ease !important;
            border: 1px solid var(--ufdr-border) !important;
            background-color: var(--ufdr-bg-card) !important;
            color: var(--ufdr-text) !important;
        }
        [data-testid="stMain"] div.stButton > button:hover,
        [data-testid="stMain"] div.stDownloadButton > button:hover {
            border-color: var(--ufdr-accent) !important;
            background-color: #1E293B !important;
        }
        [data-testid="stMain"] div.stButton > button[kind="primary"] {
            background-color: #3B82F6 !important;
            border-color: #3B82F6 !important;
            color: #FFFFFF !important;
        }
        [data-testid="stMain"] div.stButton > button[kind="primary"]:hover {
            background-color: #2563EB !important;
            border-color: #2563EB !important;
        }

        /* Inputs, selects, textareas */
        .stTextInput input, .stTextArea textarea, .stSelectbox [data-baseweb="select"] > div,
        .stMultiSelect [data-baseweb="select"] > div, .stDateInput input {
            background-color: var(--ufdr-bg-card) !important;
            color: var(--ufdr-text) !important;
            border: 1px solid var(--ufdr-border) !important;
            border-radius: 8px !important;
        }
        .stTextInput input:focus, .stTextArea textarea:focus {
            border-color: var(--ufdr-accent) !important;
            box-shadow: 0 0 0 1px var(--ufdr-accent) !important;
        }
        label, .stMarkdown p, .stCaption {
            color: var(--ufdr-text);
        }

        /* Tabs */
        .stTabs [data-baseweb="tab-list"] {
            gap: 6px;
            background-color: var(--ufdr-bg-secondary);
            padding: 4px;
            border-radius: 10px;
            border: 1px solid var(--ufdr-border);
        }
        .stTabs [data-baseweb="tab"] {
            border-radius: 7px !important;
            color: var(--ufdr-muted) !important;
            font-weight: 500 !important;
            padding: 6px 14px !important;
        }
        .stTabs [aria-selected="true"] {
            background-color: var(--ufdr-bg-card) !important;
            color: var(--ufdr-text) !important;
            border: 1px solid rgba(59, 130, 246, 0.35) !important;
        }

        /* Expanders */
        [data-testid="stExpander"] {
            background-color: var(--ufdr-bg-card) !important;
            border: 1px solid var(--ufdr-border) !important;
            border-radius: 10px !important;
        }
        [data-testid="stExpander"] summary {
            color: var(--ufdr-text) !important;
            font-weight: 500 !important;
        }

        /* Dataframes */
        [data-testid="stDataFrame"] {
            border: 1px solid var(--ufdr-border);
            border-radius: 10px;
            overflow: hidden;
        }

        /* Custom corporate cards */
        .ufdr-page-header {
            background: linear-gradient(135deg, #111827 0%, #172033 100%);
            border: 1px solid var(--ufdr-border);
            border-radius: 12px;
            padding: 1.25rem 1.5rem;
            margin-bottom: 1.25rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 1rem;
        }
        .ufdr-page-title {
            font-size: 1.45rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 0;
            letter-spacing: -0.02em;
        }
        .ufdr-page-subtitle {
            font-size: 0.88rem;
            color: #94A3B8;
            margin: 0.25rem 0 0 0;
        }
        .ufdr-kpi-card {
            background-color: #172033;
            border: 1px solid var(--ufdr-border);
            border-radius: 12px;
            padding: 1rem 1.15rem;
            transition: transform 0.15s ease, border-color 0.15s ease;
            height: 100%;
        }
        .ufdr-kpi-card:hover {
            transform: translateY(-2px);
            border-color: rgba(59, 130, 246, 0.45);
        }
        .ufdr-kpi-label {
            font-size: 0.78rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #94A3B8;
        }
        .ufdr-kpi-value {
            font-size: 1.75rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 0.35rem 0 0.2rem 0;
            line-height: 1.1;
        }
        .ufdr-kpi-sub {
            font-size: 0.78rem;
            color: #94A3B8;
        }
        .ufdr-panel {
            background-color: #172033;
            border: 1px solid var(--ufdr-border);
            border-radius: 12px;
            padding: 1.1rem 1.25rem;
            margin-bottom: 1rem;
        }
        .ufdr-section-title {
            font-size: 0.98rem;
            font-weight: 600;
            color: #F8FAFC;
            margin: 0 0 0.75rem 0;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .ufdr-badge {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 2px 9px;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 600;
            letter-spacing: 0.02em;
            border: 1px solid transparent;
        }
        .ufdr-alert {
            border-radius: 10px;
            padding: 0.9rem 1.1rem;
            margin: 0.6rem 0 1rem 0;
            border: 1px solid var(--ufdr-border);
            background-color: #172033;
        }
        .ufdr-empty {
            background-color: #172033;
            border: 1px dashed rgba(148, 163, 184, 0.3);
            border-radius: 12px;
            padding: 2.25rem 1.5rem;
            text-align: center;
            margin: 1rem 0;
        }
        .ufdr-chat-user {
            background-color: rgba(59, 130, 246, 0.14);
            border: 1px solid rgba(59, 130, 246, 0.32);
            border-radius: 10px;
            padding: 0.85rem 1rem;
            margin-bottom: 0.75rem;
        }
        .ufdr-chat-assistant {
            background-color: #172033;
            border: 1px solid var(--ufdr-border);
            border-left: 3px solid #06B6D4;
            border-radius: 10px;
            padding: 0.95rem 1.1rem;
            margin-bottom: 1rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def apply_plotly_dark_theme(fig: go.Figure, height: int = 340) -> go.Figure:
    """Apply consistent corporate dark-mode formatting to any Plotly figure."""
    fig.update_layout(
        paper_bgcolor="#172033",
        plot_bgcolor="#172033",
        font=dict(color="#F8FAFC", family="Inter, sans-serif", size=12),
        margin=dict(l=16, r=16, t=36, b=16),
        height=height,
        xaxis=dict(
            gridcolor="rgba(148, 163, 184, 0.10)",
            zerolinecolor="rgba(148, 163, 184, 0.15)",
            tickfont=dict(color="#94A3B8"),
        ),
        yaxis=dict(
            gridcolor="rgba(148, 163, 184, 0.10)",
            zerolinecolor="rgba(148, 163, 184, 0.15)",
            tickfont=dict(color="#94A3B8"),
        ),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            font=dict(color="#94A3B8", size=11),
        ),
    )
    return fig
