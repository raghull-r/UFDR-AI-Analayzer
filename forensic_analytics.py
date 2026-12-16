"""Deterministic forensic analytics, timeline correlation, network mapping, and search."""

from __future__ import annotations

import html
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx
import pandas as pd
import plotly.graph_objects as go
from sqlmodel import Session, select

from models import (
    AuditLog,
    Call,
    Case,
    Contact,
    EvidenceArtifact,
    Incident,
    LocationLog,
    MediaFile,
    Message,
    WifiLog,
)

RISK_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

KEYWORD_RULES: Dict[str, Dict[str, Any]] = {
    "Narcotics / Contraband": {
        "risk": "critical",
        "terms": ["weed", "cocaine", "heroin", "meth", "grams", "sachet", "drug", "drugs", "buyer", "stash"],
    },
    "Document / Identity Fraud": {
        "risk": "critical",
        "terms": ["fake id", "fake ids", "forged", "counterfeit", "fake passport"],
    },
    "Weapons / Violence": {
        "risk": "critical",
        "terms": ["weapon", "gun", "pistol", "ammo", "ammunition", "explosive", "kill", "attack"],
    },
    "OpSec / Evasion": {
        "risk": "high",
        "terms": [
            "do not bring your phone",
            "no phone",
            "burner",
            "delete this",
            "wipe",
            "off the grid",
            "keep quiet",
            "cops",
            "police",
        ],
    },
    "Financial / Clandestine Handoff": {
        "risk": "high",
        "terms": ["cash", "delivery", "drop", "meetup", "transfer", "usb", "package", "wire", "envelope"],
    },
    "Urgency / Night Activity": {
        "risk": "medium",
        "terms": ["2200", "midnight", "urgent", "secret", "tonight", "asap"],
    },
}


def parse_timestamp(ts: Optional[str]) -> Optional[datetime]:
    """Parse ISO-like timestamp strings into naive datetime for consistent sorting."""
    if not ts:
        return None
    cleaned = ts.strip().replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(cleaned[:19], fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def is_odd_hour(ts: Optional[str]) -> bool:
    """Return True if timestamp occurs between 00:00 and 04:59."""
    dt = parse_timestamp(ts)
    return bool(dt and 0 <= dt.hour < 5)


def score_message_forensics(body: Optional[str], timestamp: Optional[str]) -> Dict[str, Any]:
    """Evaluate a message using deterministic forensic keyword & temporal rules."""
    text = (body or "").strip()
    text_lower = text.lower()
    matched_terms: List[str] = []
    matched_categories: List[str] = []
    reasons: List[str] = []
    highest_risk = "low"

    for category, cfg in KEYWORD_RULES.items():
        hits = []
        for term in cfg["terms"]:
            pattern = r"\b" + re.escape(term) + r"\b"
            if re.search(pattern, text_lower):
                hits.append(term)
        if hits:
            matched_terms.extend(hits)
            matched_categories.append(category)
            reasons.append(f"{category}: matched {', '.join(hits)}")
            if RISK_ORDER[cfg["risk"]] > RISK_ORDER[highest_risk]:
                highest_risk = cfg["risk"]

    if is_odd_hour(timestamp):
        reasons.append("Temporal anomaly: transmitted during odd hours (00:00-04:59)")
        if RISK_ORDER["medium"] > RISK_ORDER[highest_risk]:
            highest_risk = "medium"

    # Conservative sentiment heuristic for offline mode
    negative_cues = ["threat", "kill", "do not", "fake", "burner", "police", "urgent", "problem", "risk"]
    positive_cues = ["thanks", "dinner", "happy", "great", "see you", "good", "help"]
    neg = sum(1 for w in negative_cues if w in text_lower)
    pos = sum(1 for w in positive_cues if w in text_lower)
    sentiment = round(max(-0.9, min(0.9, (pos - neg) * 0.25)), 2)

    return {
        "risk_level": highest_risk,
        "topics": json.dumps(sorted(set(matched_categories))),
        "flagged_keywords": json.dumps(sorted(set(matched_terms))),
        "risk_reasons": json.dumps(reasons),
        "sentiment_score": sentiment,
    }


def score_dataset_forensics(session: Session, case_id: Optional[int] = None, overwrite_ai: bool = False) -> Dict[str, int]:
    """Run deterministic forensic scoring across Messages, Calls, and Incident links."""
    msg_stmt = select(Message)
    call_stmt = select(Call)
    inc_stmt = select(Incident)
    if case_id is not None:
        msg_stmt = msg_stmt.where(Message.case_id == case_id)
        call_stmt = call_stmt.where(Call.case_id == case_id)
        inc_stmt = inc_stmt.where(Incident.case_id == case_id)

    messages = session.exec(msg_stmt).all()
    calls = session.exec(call_stmt).all()
    incidents = session.exec(inc_stmt).all()

    suspicious_phones = set()
    for inc in incidents:
        if inc.related_phones:
            try:
                phones = json.loads(inc.related_phones)
                suspicious_phones.update(phones)
            except Exception:
                pass

    scored_msgs = 0
    for msg in messages:
        res = score_message_forensics(msg.body, msg.timestamp)
        if res["risk_level"] in {"critical", "high"}:
            if msg.sender:
                suspicious_phones.add(msg.sender)
            if msg.receiver:
                suspicious_phones.add(msg.receiver)

        # Always populate flagged_keywords and risk_reasons
        msg.flagged_keywords = res["flagged_keywords"]
        msg.risk_reasons = res["risk_reasons"]
        if overwrite_ai or not msg.risk_level or msg.risk_level == "unknown":
            msg.risk_level = res["risk_level"]
        if overwrite_ai or not msg.topics or msg.topics == "[]":
            msg.topics = res["topics"]
        if overwrite_ai or msg.sentiment_score is None:
            msg.sentiment_score = res["sentiment_score"]
        session.add(msg)
        scored_msgs += 1

    # Call frequency & pattern scoring
    pair_counts = Counter()
    for call in calls:
        pair_counts[tuple(sorted([call.caller or "", call.callee or ""]))] += 1

    scored_calls = 0
    for call in calls:
        reasons: List[str] = []
        risk = "low"
        pattern = "normal"
        pair = tuple(sorted([call.caller or "", call.callee or ""]))
        freq = pair_counts[pair]

        involves_flagged = (call.caller in suspicious_phones) or (call.callee in suspicious_phones)
        odd = is_odd_hour(call.timestamp)

        if involves_flagged and odd:
            risk = "high"
            pattern = "suspicious"
            reasons.append("Odd-hour call involving phone number flagged in suspicious messages/incidents")
        elif involves_flagged:
            risk = "medium"
            pattern = "suspicious"
            reasons.append("Call involves phone number flagged in suspicious messages/incidents")
        elif odd:
            risk = "medium"
            pattern = "odd_hours"
            reasons.append("Call occurred during odd hours (00:00-04:59)")
        elif freq >= 5:
            pattern = "frequent"
            reasons.append(f"High-frequency pair ({freq} total calls)")

        if (call.duration or 0) > 0 and (call.duration or 0) <= 30 and involves_flagged:
            reasons.append(f"Brief call duration ({call.duration}s) with flagged party")

        call.risk_reasons = json.dumps(reasons)
        if overwrite_ai or not call.risk_level or call.risk_level == "unknown":
            call.risk_level = risk
        if overwrite_ai or not call.call_pattern:
            call.call_pattern = pattern
        session.add(call)
        scored_calls += 1

    session.commit()
    return {"messages_scored": scored_msgs, "calls_scored": scored_calls}


def build_contact_lookup(session: Session, case_id: Optional[int] = None) -> Dict[str, Dict[str, Any]]:
    """Map normalized phone numbers to Contact details."""
    stmt = select(Contact)
    if case_id is not None:
        stmt = stmt.where(Contact.case_id == case_id)
    contacts = session.exec(stmt).all()
    lookup: Dict[str, Dict[str, Any]] = {}
    for c in contacts:
        if c.phone:
            lookup[c.phone.strip()] = {
                "id": c.id,
                "name": c.name or c.phone,
                "phone": c.phone,
                "email": c.email,
                "notes": c.notes,
                "registered": True,
            }
    return lookup


def resolve_party_label(identifier: Optional[str], lookup: Dict[str, Dict[str, Any]]) -> str:
    """Resolve a phone number to 'Name (Phone)' if registered, else return identifier."""
    if not identifier:
        return "Unknown"
    key = identifier.strip()
    if key in lookup:
        return f"{lookup[key]['name']} ({key})"
    return key


def get_dashboard_metrics(session: Session, case_id: Optional[int] = None) -> Dict[str, Any]:
    """Compute real database statistics and analytics for the dashboard."""
    def _filter(stmt, model):
        return stmt.where(model.case_id == case_id) if case_id is not None else stmt

    messages = session.exec(_filter(select(Message), Message)).all()
    calls = session.exec(_filter(select(Call), Call)).all()
    contacts = session.exec(_filter(select(Contact), Contact)).all()
    media = session.exec(_filter(select(MediaFile), MediaFile)).all()
    locations = session.exec(_filter(select(LocationLog), LocationLog)).all()
    wifi_logs = session.exec(_filter(select(WifiLog), WifiLog)).all()
    incidents = session.exec(_filter(select(Incident), Incident)).all()
    artifacts = session.exec(_filter(select(EvidenceArtifact), EvidenceArtifact)).all()
    audits = session.exec(select(AuditLog).order_by(AuditLog.id.desc()).limit(10)).all()

    risk_counts = Counter()
    source_counts = Counter()
    hourly_activity = Counter()
    daily_activity = defaultdict(lambda: {"messages": 0, "calls": 0})
    keyword_counts = Counter()

    for m in messages:
        risk_counts[(m.risk_level or "unknown").lower()] += 1
        source_counts[m.source or "unknown"] += 1
        dt = parse_timestamp(m.timestamp)
        if dt:
            hourly_activity[dt.hour] += 1
            daily_activity[dt.strftime("%Y-%m-%d")]["messages"] += 1
        if m.flagged_keywords:
            try:
                for kw in json.loads(m.flagged_keywords):
                    keyword_counts[kw] += 1
            except Exception:
                pass

    call_type_counts = Counter()
    for c in calls:
        call_type_counts[c.type or "unknown"] += 1
        dt = parse_timestamp(c.timestamp)
        if dt:
            hourly_activity[dt.hour] += 1
            daily_activity[dt.strftime("%Y-%m-%d")]["calls"] += 1

    media_type_counts = Counter((mf.file_type or "unknown") for mf in media)
    integrity_counts = Counter((art.integrity_status or "unverified") for art in artifacts)

    total_records = (
        len(messages)
        + len(calls)
        + len(contacts)
        + len(media)
        + len(locations)
        + len(wifi_logs)
        + len(incidents)
    )

    return {
        "counts": {
            "total_records": total_records,
            "messages": len(messages),
            "calls": len(calls),
            "contacts": len(contacts),
            "media": len(media),
            "images": media_type_counts.get("image", 0),
            "videos": media_type_counts.get("video", 0),
            "locations": len(locations),
            "wifi": len(wifi_logs),
            "incidents": len(incidents),
            "artifacts": len(artifacts),
            "high_critical": risk_counts.get("critical", 0) + risk_counts.get("high", 0),
        },
        "risk_distribution": dict(risk_counts),
        "message_sources": dict(source_counts),
        "call_types": dict(call_type_counts),
        "media_types": dict(media_type_counts),
        "integrity_distribution": dict(integrity_counts),
        "hourly_activity": dict(sorted(hourly_activity.items())),
        "daily_activity": dict(sorted(daily_activity.items())),
        "top_keywords": keyword_counts.most_common(12),
        "recent_audits": [
            {
                "timestamp": a.timestamp,
                "action": a.action,
                "category": a.category,
                "target": a.target or "-",
                "details": a.details or "-",
                "status": a.status,
            }
            for a in audits
        ],
    }


def compute_suspicious_findings(session: Session, case_id: Optional[int] = None) -> List[Dict[str, Any]]:
    """Return evidence-backed suspicious findings referencing exact database records."""
    findings: List[Dict[str, Any]] = []
    lookup = build_contact_lookup(session, case_id)

    msg_stmt = select(Message)
    inc_stmt = select(Incident)
    call_stmt = select(Call)
    media_stmt = select(MediaFile)
    if case_id is not None:
        msg_stmt = msg_stmt.where(Message.case_id == case_id)
        inc_stmt = inc_stmt.where(Incident.case_id == case_id)
        call_stmt = call_stmt.where(Call.case_id == case_id)
        media_stmt = media_stmt.where(MediaFile.case_id == case_id)

    messages = session.exec(msg_stmt).all()
    incidents = session.exec(inc_stmt).all()
    calls = session.exec(call_stmt).all()
    media_files = session.exec(media_stmt).all()

    # 1. Critical & High messages
    for m in messages:
        if (m.risk_level or "").lower() in {"critical", "high"}:
            reasons = []
            if m.risk_reasons:
                try:
                    reasons = json.loads(m.risk_reasons)
                except Exception:
                    reasons = [m.risk_reasons]
            findings.append(
                {
                    "severity": m.risk_level.lower(),
                    "title": f"Flagged {m.source or 'Message'} Communication",
                    "evidence_ref": f"MSG #{m.id}",
                    "timestamp": m.timestamp or "Unknown",
                    "summary": m.body or "",
                    "explanation": "; ".join(reasons) if reasons else (m.ai_summary or "Flagged by risk classifier"),
                    "parties": f"{resolve_party_label(m.sender, lookup)} -> {resolve_party_label(m.receiver, lookup)}",
                }
            )

    # 2. Pre-extracted incidents
    for inc in incidents:
        findings.append(
            {
                "severity": (inc.risk_level or "high").lower(),
                "title": f"Incident Alert: {inc.incident_type}",
                "evidence_ref": f"INC #{inc.id}",
                "timestamp": inc.timestamp or "Unknown",
                "summary": inc.detail or "",
                "explanation": f"Recorded in ufdr incidents log"
                + (f" | Location: {inc.location}" if inc.location else "")
                + (f" | Media: {inc.media_ref}" if inc.media_ref else ""),
                "parties": inc.related_phones or "Device Owner",
            }
        )

    # 3. Odd-hour or high-risk calls
    for c in calls:
        if (c.risk_level or "").lower() in {"critical", "high"}:
            reasons = []
            if c.risk_reasons:
                try:
                    reasons = json.loads(c.risk_reasons)
                except Exception:
                    reasons = [c.risk_reasons]
            findings.append(
                {
                    "severity": c.risk_level.lower(),
                    "title": f"Suspicious {c.type or 'Voice'} Call",
                    "evidence_ref": f"CALL #{c.id}",
                    "timestamp": c.timestamp or "Unknown",
                    "summary": f"Duration {c.duration}s ({c.type or 'unknown'})",
                    "explanation": "; ".join(reasons) if reasons else "Flagged call anomaly",
                    "parties": f"{resolve_party_label(c.caller, lookup)} -> {resolve_party_label(c.callee, lookup)}",
                }
            )

    # 4. Flagged media files
    for mf in media_files:
        if (mf.risk_level or "").lower() in {"critical", "high"}:
            findings.append(
                {
                    "severity": mf.risk_level.lower(),
                    "title": f"Flagged Media Artifact: {mf.filename}",
                    "evidence_ref": f"MEDIA #{mf.id}",
                    "timestamp": mf.modified_time or "Unknown",
                    "summary": mf.ai_description or f"{mf.file_type} artifact ({mf.filename})",
                    "explanation": f"Detected objects: {mf.detected_objects or '[]'}",
                    "parties": f"Linked Msg #{mf.message_id}" if mf.message_id else "Device Gallery",
                }
            )

    findings.sort(
        key=lambda f: (RISK_ORDER.get(f["severity"], 0), f["timestamp"]),
        reverse=True,
    )
    return findings


def build_unified_timeline(session: Session, case_id: Optional[int] = None) -> List[Dict[str, Any]]:
    """Build a unified chronological forensic timeline from Messages, Calls, Locations, Wi-Fi, and Incidents."""
    lookup = build_contact_lookup(session, case_id)
    events: List[Dict[str, Any]] = []

    def _q(model):
        stmt = select(model)
        return stmt.where(model.case_id == case_id) if case_id is not None else stmt

    for m in session.exec(_q(Message)).all():
        dt = parse_timestamp(m.timestamp)
        events.append(
            {
                "event_uid": f"MSG-{m.id}",
                "source_table": "Message",
                "record_id": m.id,
                "timestamp": m.timestamp or "",
                "dt": dt,
                "category": "Message",
                "subtype": (m.source or "message").upper(),
                "actor": resolve_party_label(m.sender, lookup),
                "counterparty": resolve_party_label(m.receiver, lookup),
                "raw_actor": m.sender or "",
                "raw_counterparty": m.receiver or "",
                "summary": (m.body or "")[:120],
                "risk_level": (m.risk_level or "unknown").lower(),
                "details": {
                    "id": m.id,
                    "source": m.source,
                    "sender": m.sender,
                    "receiver": m.receiver,
                    "body": m.body,
                    "attachments": m.attachments,
                    "flagged_keywords": m.flagged_keywords,
                    "risk_reasons": m.risk_reasons,
                    "ai_summary": m.ai_summary,
                },
            }
        )

    for c in session.exec(_q(Call)).all():
        dt = parse_timestamp(c.timestamp)
        events.append(
            {
                "event_uid": f"CALL-{c.id}",
                "source_table": "Call",
                "record_id": c.id,
                "timestamp": c.timestamp or "",
                "dt": dt,
                "category": "Call",
                "subtype": (c.type or "call").upper(),
                "actor": resolve_party_label(c.caller, lookup),
                "counterparty": resolve_party_label(c.callee, lookup),
                "raw_actor": c.caller or "",
                "raw_counterparty": c.callee or "",
                "summary": f"{(c.type or 'call').title()} call ({c.duration or 0}s)",
                "risk_level": (c.risk_level or "unknown").lower(),
                "details": {
                    "id": c.id,
                    "caller": c.caller,
                    "callee": c.callee,
                    "duration_seconds": c.duration,
                    "type": c.type,
                    "call_pattern": c.call_pattern,
                    "risk_reasons": c.risk_reasons,
                },
            }
        )

    for loc in session.exec(_q(LocationLog)).all():
        dt = parse_timestamp(loc.timestamp)
        events.append(
            {
                "event_uid": f"LOC-{loc.id}",
                "source_table": "LocationLog",
                "record_id": loc.id,
                "timestamp": loc.timestamp or "",
                "dt": dt,
                "category": "Location",
                "subtype": "GPS",
                "actor": "Device GPS",
                "counterparty": f"{loc.latitude:.5f}, {loc.longitude:.5f}" if loc.latitude is not None else "N/A",
                "raw_actor": "Device",
                "raw_counterparty": "",
                "summary": f"GPS coordinates ({loc.latitude:.5f}, {loc.longitude:.5f})",
                "risk_level": "medium" if is_odd_hour(loc.timestamp) else "low",
                "details": {
                    "id": loc.id,
                    "latitude": loc.latitude,
                    "longitude": loc.longitude,
                    "source": loc.source,
                },
            }
        )

    for w in session.exec(_q(WifiLog)).all():
        dt = parse_timestamp(w.timestamp)
        events.append(
            {
                "event_uid": f"WIFI-{w.id}",
                "source_table": "WifiLog",
                "record_id": w.id,
                "timestamp": w.timestamp or "",
                "dt": dt,
                "category": "Wi-Fi",
                "subtype": "WLAN",
                "actor": "Device WLAN",
                "counterparty": w.ssid or "Unknown SSID",
                "raw_actor": "Device",
                "raw_counterparty": w.bssid or "",
                "summary": f"Connected to SSID '{w.ssid}' ({w.bssid})",
                "risk_level": "low",
                "details": {
                    "id": w.id,
                    "ssid": w.ssid,
                    "bssid": w.bssid,
                },
            }
        )

    for inc in session.exec(_q(Incident)).all():
        dt = parse_timestamp(inc.timestamp)
        events.append(
            {
                "event_uid": f"INC-{inc.id}",
                "source_table": "Incident",
                "record_id": inc.id,
                "timestamp": inc.timestamp or "",
                "dt": dt,
                "category": "Incident",
                "subtype": (inc.incident_type or "incident").upper(),
                "actor": inc.related_phones or "Device Owner",
                "counterparty": inc.location or inc.media_ref or "Case Alert",
                "raw_actor": inc.related_phones or "",
                "raw_counterparty": "",
                "summary": inc.detail or "",
                "risk_level": (inc.risk_level or "high").lower(),
                "details": {
                    "id": inc.id,
                    "incident_type": inc.incident_type,
                    "detail": inc.detail,
                    "related_phones": inc.related_phones,
                    "location": inc.location,
                    "media_ref": inc.media_ref,
                },
            }
        )

    events.sort(key=lambda e: e["dt"] or datetime.min)
    return events


def detect_unusual_sequences(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Detect unusual chronological activity sequences across messages, calls, and locations."""
    sequences: List[Dict[str, Any]] = []
    timed = [e for e in events if e["dt"] is not None]

    # 1. High-risk message closely followed by call or location log (within 45 mins)
    for idx, ev in enumerate(timed):
        if ev["category"] == "Message" and ev["risk_level"] in {"critical", "high"}:
            window_matches = []
            for nxt in timed[idx + 1 :]:
                delta_min = (nxt["dt"] - ev["dt"]).total_seconds() / 60.0
                if delta_min > 45:
                    break
                if nxt["category"] in {"Call", "Location", "Incident"}:
                    window_matches.append((nxt, round(delta_min, 1)))
            if window_matches:
                refs = [f"{m['event_uid']} (+{d}m)" for m, d in window_matches[:4]]
                sequences.append(
                    {
                        "sequence_type": "High-Risk Message Followed by Activity",
                        "severity": ev["risk_level"],
                        "start_time": ev["timestamp"],
                        "anchor_event": ev["event_uid"],
                        "description": f"{ev['event_uid']} ({ev['summary'][:70]}) followed within 45m by {', '.join(refs)}",
                        "related_events": [ev["event_uid"]] + [m["event_uid"] for m, _ in window_matches[:4]],
                    }
                )

    # 2. Communication burst (>= 4 communications in 30 minutes)
    comm_events = [e for e in timed if e["category"] in {"Message", "Call"}]
    i = 0
    while i < len(comm_events):
        j = i
        while j < len(comm_events) and (comm_events[j]["dt"] - comm_events[i]["dt"]).total_seconds() <= 1800:
            j += 1
        burst_len = j - i
        if burst_len >= 4:
            slice_events = comm_events[i:j]
            has_risk = any(e["risk_level"] in {"critical", "high"} for e in slice_events)
            sequences.append(
                {
                    "sequence_type": "Rapid Communication Burst",
                    "severity": "high" if has_risk else "medium",
                    "start_time": slice_events[0]["timestamp"],
                    "anchor_event": slice_events[0]["event_uid"],
                    "description": f"{burst_len} communications occurred within 30 minutes starting at {slice_events[0]['timestamp']}",
                    "related_events": [e["event_uid"] for e in slice_events],
                }
            )
            i = j
        else:
            i += 1

    return sequences


def build_contact_network(
    session: Session,
    case_id: Optional[int] = None,
    comm_type: str = "all",
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    suspicious_only: bool = False,
) -> Dict[str, Any]:
    """Build contact relationship graph, centrality metrics, and anomaly insights."""
    lookup = build_contact_lookup(session, case_id)

    msg_stmt = select(Message)
    call_stmt = select(Call)
    if case_id is not None:
        msg_stmt = msg_stmt.where(Message.case_id == case_id)
        call_stmt = call_stmt.where(Call.case_id == case_id)

    messages = session.exec(msg_stmt).all()
    calls = session.exec(call_stmt).all()

    start_dt = parse_timestamp(start_date) if start_date else None
    end_dt = parse_timestamp(end_date) if end_date else None

    def _in_range(ts: Optional[str]) -> bool:
        dt = parse_timestamp(ts)
        if not dt:
            return True
        if start_dt and dt < start_dt:
            return False
        if end_dt and dt > end_dt:
            return False
        return True

    graph = nx.Graph()
    node_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "identifier": "",
            "label": "",
            "registered": False,
            "messages_count": 0,
            "calls_count": 0,
            "call_duration_sec": 0,
            "high_risk_count": 0,
            "odd_hour_count": 0,
        }
    )
    edge_stats: Dict[Tuple[str, str], Dict[str, Any]] = defaultdict(
        lambda: {
            "messages": 0,
            "calls": 0,
            "call_duration": 0,
            "high_risk": 0,
            "odd_hours": 0,
            "timestamps": [],
        }
    )

    def _touch_node(ident: str):
        info = lookup.get(ident)
        st = node_stats[ident]
        st["identifier"] = ident
        st["label"] = info["name"] if info else ident
        st["registered"] = bool(info)
        st["email"] = info["email"] if info else None

    if comm_type in {"all", "messages"}:
        for m in messages:
            if not _in_range(m.timestamp):
                continue
            if suspicious_only and (m.risk_level or "").lower() not in {"critical", "high"}:
                continue
            s = (m.sender or "Unknown").strip()
            r = (m.receiver or "Unknown").strip()
            _touch_node(s)
            _touch_node(r)
            node_stats[s]["messages_count"] += 1
            node_stats[r]["messages_count"] += 1
            is_risky = (m.risk_level or "").lower() in {"critical", "high"}
            odd = is_odd_hour(m.timestamp)
            if is_risky:
                node_stats[s]["high_risk_count"] += 1
                node_stats[r]["high_risk_count"] += 1
            if odd:
                node_stats[s]["odd_hour_count"] += 1
                node_stats[r]["odd_hour_count"] += 1
            pair = tuple(sorted([s, r]))
            edge_stats[pair]["messages"] += 1
            if is_risky:
                edge_stats[pair]["high_risk"] += 1
            if odd:
                edge_stats[pair]["odd_hours"] += 1
            if m.timestamp:
                edge_stats[pair]["timestamps"].append(m.timestamp)

    if comm_type in {"all", "calls"}:
        for c in calls:
            if not _in_range(c.timestamp):
                continue
            if suspicious_only and (c.risk_level or "").lower() not in {"critical", "high"}:
                continue
            s = (c.caller or "Unknown").strip()
            r = (c.callee or "Unknown").strip()
            _touch_node(s)
            _touch_node(r)
            dur = int(c.duration or 0)
            node_stats[s]["calls_count"] += 1
            node_stats[r]["calls_count"] += 1
            node_stats[s]["call_duration_sec"] += dur
            node_stats[r]["call_duration_sec"] += dur
            is_risky = (c.risk_level or "").lower() in {"critical", "high"}
            odd = is_odd_hour(c.timestamp)
            if is_risky:
                node_stats[s]["high_risk_count"] += 1
                node_stats[r]["high_risk_count"] += 1
            if odd:
                node_stats[s]["odd_hour_count"] += 1
                node_stats[r]["odd_hour_count"] += 1
            pair = tuple(sorted([s, r]))
            edge_stats[pair]["calls"] += 1
            edge_stats[pair]["call_duration"] += dur
            if is_risky:
                edge_stats[pair]["high_risk"] += 1
            if odd:
                edge_stats[pair]["odd_hours"] += 1
            if c.timestamp:
                edge_stats[pair]["timestamps"].append(c.timestamp)

    for ident, st in node_stats.items():
        graph.add_node(ident, **st)

    for (u, v), est in edge_stats.items():
        weight = est["messages"] + est["calls"]
        graph.add_edge(u, v, weight=weight, **est)

    deg_cent = nx.degree_centrality(graph) if graph.number_of_nodes() > 1 else {}
    bet_cent = nx.betweenness_centrality(graph) if graph.number_of_nodes() > 2 else {}

    nodes_table = []
    for ident, st in node_stats.items():
        total_comm = st["messages_count"] + st["calls_count"]
        nodes_table.append(
            {
                "Identifier": ident,
                "Contact Name": st["label"],
                "Registered": "Yes" if st["registered"] else "Unregistered",
                "Messages": st["messages_count"],
                "Calls": st["calls_count"],
                "Total Interactions": total_comm,
                "Call Duration (s)": st["call_duration_sec"],
                "High-Risk Events": st["high_risk_count"],
                "Odd-Hour Events": st["odd_hour_count"],
                "Connections": graph.degree(ident),
                "Centrality": round(deg_cent.get(ident, 0.0), 3),
                "Betweenness": round(bet_cent.get(ident, 0.0), 3),
            }
        )
    nodes_table.sort(key=lambda x: (x["High-Risk Events"], x["Total Interactions"]), reverse=True)

    edges_table = []
    for (u, v), est in edge_stats.items():
        ts_sorted = sorted(est["timestamps"])
        edges_table.append(
            {
                "Party A": resolve_party_label(u, lookup),
                "Party B": resolve_party_label(v, lookup),
                "Raw A": u,
                "Raw B": v,
                "Messages": est["messages"],
                "Calls": est["calls"],
                "Total": est["messages"] + est["calls"],
                "Call Duration (s)": est["call_duration"],
                "High-Risk Events": est["high_risk"],
                "Odd-Hour Events": est["odd_hours"],
                "First Seen": ts_sorted[0] if ts_sorted else "-",
                "Last Seen": ts_sorted[-1] if ts_sorted else "-",
            }
        )
    edges_table.sort(key=lambda x: (x["High-Risk Events"], x["Total"]), reverse=True)

    anomalies = []
    for row in nodes_table:
        if row["Registered"] == "Unregistered" and row["High-Risk Events"] > 0:
            anomalies.append(
                f"Unregistered number {row['Identifier']} involved in {row['High-Risk Events']} high-risk events"
            )
    for erow in edges_table:
        if erow["Odd-Hour Events"] >= 2 and erow["High-Risk Events"] > 0:
            anomalies.append(
                f"Suspicious odd-hour channel between {erow['Party A']} and {erow['Party B']} ({erow['Odd-Hour Events']} odd-hour events)"
            )

    return {
        "graph": graph,
        "nodes": nodes_table,
        "edges": edges_table,
        "anomalies": anomalies,
        "lookup": lookup,
    }


def create_network_figure(graph: nx.Graph, max_nodes: int = 45) -> go.Figure:
    """Render an interactive dark-theme Plotly contact relationship graph."""
    if graph.number_of_nodes() == 0:
        fig = go.Figure()
        fig.update_layout(
            paper_bgcolor="#172033",
            plot_bgcolor="#172033",
            font=dict(color="#94A3B8", family="Inter, sans-serif"),
            annotations=[
                dict(
                    text="No communication links match the selected filters.",
                    xref="paper",
                    yref="paper",
                    showarrow=False,
                    font=dict(size=14, color="#94A3B8"),
                )
            ],
        )
        return fig

    # Keep top nodes by interaction volume if graph is large
    if graph.number_of_nodes() > max_nodes:
        ranked = sorted(
            graph.nodes(data=True),
            key=lambda item: (item[1].get("high_risk_count", 0), item[1].get("messages_count", 0) + item[1].get("calls_count", 0)),
            reverse=True,
        )[:max_nodes]
        sub = graph.subgraph([n for n, _ in ranked]).copy()
    else:
        sub = graph

    pos = nx.spring_layout(sub, k=0.65, iterations=50, seed=42)

    edge_x, edge_y = [], []
    high_edge_x, high_edge_y = [], []
    for u, v, data in sub.edges(data=True):
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        if data.get("high_risk", 0) > 0:
            high_edge_x.extend([x0, x1, None])
            high_edge_y.extend([y0, y1, None])
        else:
            edge_x.extend([x0, x1, None])
            edge_y.extend([y0, y1, None])

    traces = [
        go.Scatter(
            x=edge_x,
            y=edge_y,
            line=dict(width=1, color="rgba(148, 163, 184, 0.28)"),
            hoverinfo="none",
            mode="lines",
            name="Standard Link",
        ),
        go.Scatter(
            x=high_edge_x,
            y=high_edge_y,
            line=dict(width=2, color="rgba(239, 68, 68, 0.72)"),
            hoverinfo="none",
            mode="lines",
            name="Flagged Link",
        ),
    ]

    node_x, node_y, node_size, node_color, node_text, node_hover = [], [], [], [], [], []
    for n, data in sub.nodes(data=True):
        x, y = pos[n]
        node_x.append(x)
        node_y.append(y)
        total = data.get("messages_count", 0) + data.get("calls_count", 0)
        risk = data.get("high_risk_count", 0)
        node_size.append(max(14, min(42, 12 + total * 0.6)))
        if risk >= 2:
            node_color.append("#EF4444")
        elif risk == 1:
            node_color.append("#F59E0B")
        elif not data.get("registered", False):
            node_color.append("#06B6D4")
        else:
            node_color.append("#3B82F6")

        label = data.get("label", n)
        node_text.append(label if total >= 8 or risk > 0 else "")
        node_hover.append(
            f"<b>{html.escape(str(label))}</b><br>"
            f"ID: {html.escape(str(n))}<br>"
            f"Registered: {'Yes' if data.get('registered') else 'No'}<br>"
            f"Messages: {data.get('messages_count', 0)} | Calls: {data.get('calls_count', 0)}<br>"
            f"High-Risk Events: {risk} | Odd-Hour: {data.get('odd_hour_count', 0)}"
        )

    traces.append(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=node_text,
            textposition="top center",
            textfont=dict(size=10, color="#F8FAFC"),
            hovertext=node_hover,
            hoverinfo="text",
            marker=dict(
                size=node_size,
                color=node_color,
                line=dict(width=1.5, color="#0B1120"),
            ),
            name="Contacts",
        )
    )

    fig = go.Figure(data=traces)
    fig.update_layout(
        showlegend=True,
        legend=dict(orientation="h", yanchor="bottom", y=1.01, xanchor="left", x=0, font=dict(color="#94A3B8")),
        hovermode="closest",
        margin=dict(b=10, l=10, r=10, t=30),
        paper_bgcolor="#172033",
        plot_bgcolor="#172033",
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        height=540,
    )
    return fig


def highlight_text_safe(text: Optional[str], search_term: str, case_sensitive: bool = False) -> str:
    """Safely HTML-escape text and wrap matched search terms in <mark>."""
    if not text:
        return ""
    escaped = html.escape(text)
    if not search_term:
        return escaped
    pattern = re.escape(html.escape(search_term))
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.sub(
        f"({pattern})",
        r"<mark style='background-color: rgba(245, 158, 11, 0.35); color: #F8FAFC; padding: 1px 4px; border-radius: 3px; border: 1px solid #F59E0B;'>\1</mark>",
        escaped,
        flags=flags,
    )


def search_all_evidence(
    session: Session,
    search_term: str = "",
    case_sensitive: bool = False,
    exact_match: bool = False,
    categories: Optional[List[str]] = None,
    risk_levels: Optional[List[str]] = None,
    contact_filter: str = "",
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    case_id: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Global evidence search across Messages, Calls, Contacts, Media, Locations, Wi-Fi, and Incidents."""
    selected_cats = set(categories or ["Message", "Call", "Contact", "Media", "Location", "Wi-Fi", "Incident"])
    selected_risks = {r.lower() for r in risk_levels} if risk_levels else None
    start_dt = parse_timestamp(start_date) if start_date else None
    end_dt = parse_timestamp(end_date) if end_date else None
    contact_q = contact_filter.strip().lower()

    def _matches_text(value: Optional[str]) -> bool:
        if not search_term:
            return True
        if not value:
            return False
        hay = value if case_sensitive else value.lower()
        needle = search_term if case_sensitive else search_term.lower()
        if exact_match:
            return bool(re.search(r"\b" + re.escape(needle) + r"\b", hay))
        return needle in hay

    def _matches_date(ts: Optional[str]) -> bool:
        if not start_dt and not end_dt:
            return True
        dt = parse_timestamp(ts)
        if not dt:
            return False
        if start_dt and dt < start_dt:
            return False
        if end_dt and dt > end_dt:
            return False
        return True

    def _matches_risk(risk: Optional[str]) -> bool:
        if not selected_risks:
            return True
        return (risk or "unknown").lower() in selected_risks

    def _q(model):
        stmt = select(model)
        return stmt.where(model.case_id == case_id) if case_id is not None else stmt

    results: List[Dict[str, Any]] = []

    if "Message" in selected_cats:
        for m in session.exec(_q(Message)).all():
            if not _matches_date(m.timestamp) or not _matches_risk(m.risk_level):
                continue
            if contact_q and contact_q not in f"{m.sender} {m.receiver}".lower():
                continue
            fields = {"body": m.body, "sender": m.sender, "receiver": m.receiver, "source": m.source, "ai_summary": m.ai_summary}
            matched = [k for k, v in fields.items() if _matches_text(v)]
            if not search_term or matched:
                results.append(
                    {
                        "category": "Message",
                        "record_ref": f"MSG #{m.id}",
                        "timestamp": m.timestamp or "-",
                        "parties": f"{m.sender} -> {m.receiver}",
                        "content": m.body or "",
                        "risk_level": (m.risk_level or "unknown").lower(),
                        "matched_fields": ", ".join(matched) if search_term else "filter",
                        "extra": f"Source: {m.source or 'unknown'}" + (f" | Keywords: {m.flagged_keywords}" if m.flagged_keywords and m.flagged_keywords != "[]" else ""),
                    }
                )

    if "Call" in selected_cats:
        for c in session.exec(_q(Call)).all():
            if not _matches_date(c.timestamp) or not _matches_risk(c.risk_level):
                continue
            if contact_q and contact_q not in f"{c.caller} {c.callee}".lower():
                continue
            fields = {"caller": c.caller, "callee": c.callee, "type": c.type, "pattern": c.call_pattern}
            matched = [k for k, v in fields.items() if _matches_text(v)]
            if not search_term or matched:
                results.append(
                    {
                        "category": "Call",
                        "record_ref": f"CALL #{c.id}",
                        "timestamp": c.timestamp or "-",
                        "parties": f"{c.caller} -> {c.callee}",
                        "content": f"{c.type or 'call'} call, duration {c.duration or 0}s",
                        "risk_level": (c.risk_level or "unknown").lower(),
                        "matched_fields": ", ".join(matched) if search_term else "filter",
                        "extra": f"Pattern: {c.call_pattern or 'normal'}",
                    }
                )

    if "Contact" in selected_cats and not start_dt and not end_dt:
        for ct in session.exec(_q(Contact)).all():
            if selected_risks and "unknown" not in selected_risks and "low" not in selected_risks:
                continue
            if contact_q and contact_q not in f"{ct.name} {ct.phone} {ct.email}".lower():
                continue
            fields = {"name": ct.name, "phone": ct.phone, "email": ct.email, "notes": ct.notes}
            matched = [k for k, v in fields.items() if _matches_text(v)]
            if not search_term or matched:
                results.append(
                    {
                        "category": "Contact",
                        "record_ref": f"CONTACT #{ct.id}",
                        "timestamp": "-",
                        "parties": f"{ct.name or 'Unnamed'} ({ct.phone or 'N/A'})",
                        "content": f"Email: {ct.email or 'N/A'} | Notes: {ct.notes or 'None'}",
                        "risk_level": "low",
                        "matched_fields": ", ".join(matched) if search_term else "filter",
                        "extra": "Address Book",
                    }
                )

    if "Media" in selected_cats:
        for mf in session.exec(_q(MediaFile)).all():
            if not _matches_risk(mf.risk_level):
                continue
            if contact_q:
                continue
            fields = {
                "filename": mf.filename,
                "ai_description": mf.ai_description,
                "contains_text": mf.contains_text,
                "detected_objects": mf.detected_objects,
                "tags": mf.tags,
            }
            matched = [k for k, v in fields.items() if _matches_text(v)]
            if not search_term or matched:
                results.append(
                    {
                        "category": "Media",
                        "record_ref": f"MEDIA #{mf.id}",
                        "timestamp": mf.modified_time or "-",
                        "parties": mf.filename or "",
                        "content": mf.ai_description or f"{mf.file_type} ({mf.file_size or 0} bytes)",
                        "risk_level": (mf.risk_level or "unknown").lower(),
                        "matched_fields": ", ".join(matched) if search_term else "filter",
                        "extra": f"SHA-256: {(mf.sha256_hash or 'N/A')[:16]}...",
                    }
                )

    if "Incident" in selected_cats:
        for inc in session.exec(_q(Incident)).all():
            if not _matches_date(inc.timestamp) or not _matches_risk(inc.risk_level):
                continue
            if contact_q and contact_q not in (inc.related_phones or "").lower():
                continue
            fields = {"incident_type": inc.incident_type, "detail": inc.detail, "location": inc.location, "related_phones": inc.related_phones}
            matched = [k for k, v in fields.items() if _matches_text(v)]
            if not search_term or matched:
                results.append(
                    {
                        "category": "Incident",
                        "record_ref": f"INC #{inc.id}",
                        "timestamp": inc.timestamp or "-",
                        "parties": inc.related_phones or "Device Owner",
                        "content": inc.detail or "",
                        "risk_level": (inc.risk_level or "high").lower(),
                        "matched_fields": ", ".join(matched) if search_term else "filter",
                        "extra": f"Type: {inc.incident_type}",
                    }
                )

    if "Location" in selected_cats:
        for loc in session.exec(_q(LocationLog)).all():
            if not _matches_date(loc.timestamp):
                continue
            if contact_q:
                continue
            coord_str = f"{loc.latitude}, {loc.longitude}"
            if not search_term or _matches_text(coord_str) or _matches_text(loc.timestamp):
                results.append(
                    {
                        "category": "Location",
                        "record_ref": f"LOC #{loc.id}",
                        "timestamp": loc.timestamp or "-",
                        "parties": "Device GPS",
                        "content": f"Latitude: {loc.latitude}, Longitude: {loc.longitude}",
                        "risk_level": "medium" if is_odd_hour(loc.timestamp) else "low",
                        "matched_fields": "coordinates" if search_term else "filter",
                        "extra": loc.source or "location_log.json",
                    }
                )

    if "Wi-Fi" in selected_cats:
        for w in session.exec(_q(WifiLog)).all():
            if not _matches_date(w.timestamp):
                continue
            if contact_q:
                continue
            fields = {"ssid": w.ssid, "bssid": w.bssid}
            matched = [k for k, v in fields.items() if _matches_text(v)]
            if not search_term or matched:
                results.append(
                    {
                        "category": "Wi-Fi",
                        "record_ref": f"WIFI #{w.id}",
                        "timestamp": w.timestamp or "-",
                        "parties": w.ssid or "Unknown",
                        "content": f"SSID: {w.ssid} | BSSID: {w.bssid}",
                        "risk_level": "low",
                        "matched_fields": ", ".join(matched) if search_term else "filter",
                        "extra": "WLAN Association",
                    }
                )

    results.sort(key=lambda r: (RISK_ORDER.get(r["risk_level"], 0), r["timestamp"]), reverse=True)
    return results


def find_duplicate_media(session: Session, case_id: Optional[int] = None) -> List[Dict[str, Any]]:
    """Identify duplicate media files using exact SHA-256 hash comparison."""
    stmt = select(MediaFile)
    if case_id is not None:
        stmt = stmt.where(MediaFile.case_id == case_id)
    media_files = session.exec(stmt).all()

    by_hash: Dict[str, List[MediaFile]] = defaultdict(list)
    for mf in media_files:
        if mf.sha256_hash:
            by_hash[mf.sha256_hash].append(mf)

    duplicates = []
    for sha, group in by_hash.items():
        if len(group) > 1:
            duplicates.append(
                {
                    "sha256": sha,
                    "count": len(group),
                    "filenames": [g.filename for g in group],
                    "file_size": group[0].file_size,
                }
            )
    return duplicates
