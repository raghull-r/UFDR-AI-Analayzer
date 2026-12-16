"""AI-powered forensic analysis using Google Gemini API with strict evidence grounding."""

from __future__ import annotations

import base64
import json
import mimetypes
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from google import genai
from google.genai.errors import APIError
from sqlmodel import Session, select

from forensic_analytics import (
    build_contact_lookup,
    compute_suspicious_findings,
    get_dashboard_metrics,
    resolve_party_label,
)
from models import Call, Case, Incident, LocationLog, MediaFile, Message, WifiLog

BASE_DIR = Path(__file__).resolve().parent


class AIAnalyzer:
    """AI-powered analysis using Google Gemini API for UFDR forensic data."""

    def __init__(self, runtime_api_key: Optional[str] = None, model_name: Optional[str] = None):
        self.api_key: Optional[str] = None
        self.key_source: str = "Not Configured"
        self.client = None
        self.model_name = model_name or os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

        self._resolve_api_key(runtime_api_key)
        if self.api_key:
            try:
                self.client = genai.Client(api_key=self.api_key)
            except Exception as exc:
                print(f"Gemini AI client initialization failed: {exc}")
                self.client = None

    def _resolve_api_key(self, runtime_api_key: Optional[str]) -> None:
        """Resolve API key securely from runtime override, env var, config.py, or apikey.txt."""
        if runtime_api_key and runtime_api_key.strip():
            self.api_key = runtime_api_key.strip()
            self.key_source = "Session Runtime"
            return

        env_key = os.getenv("GEMINI_API_KEY", "").strip()
        if env_key and env_key != "your_actual_api_key_here":
            self.api_key = env_key
            self.key_source = "Environment Variable (GEMINI_API_KEY)"
            return

        try:
            from config import GEMINI_API_KEY  # type: ignore

            cfg_key = (GEMINI_API_KEY or "").strip()
            if cfg_key and cfg_key != "your_actual_api_key_here":
                self.api_key = cfg_key
                self.key_source = "config.py"
                return
        except ImportError:
            pass

        for candidate in (Path("apikey.txt"), BASE_DIR / "apikey.txt"):
            if candidate.is_file():
                try:
                    raw = candidate.read_text(encoding="utf-8").strip()
                    first_line = raw.splitlines()[0].strip() if raw else ""
                    if first_line and not first_line.startswith("[YOUR API KEY"):
                        self.api_key = first_line
                        self.key_source = str(candidate.name)
                        return
                except Exception:
                    pass

    def get_key_source(self) -> str:
        """Return safe description of where the API key was loaded from (never the key itself)."""
        return self.key_source

    def is_available(self) -> bool:
        """Check if AI analysis client is initialized."""
        return self.client is not None

    def test_connection(self) -> Dict[str, Any]:
        """Test connectivity and API key validity against Gemini."""
        if not self.is_available():
            return {
                "connected": False,
                "error": "AI client not initialized",
                "suggestion": "Set GEMINI_API_KEY environment variable or enter a session key in Settings.",
            }

        try:
            start = time.time()
            response = self.client.models.generate_content(
                model=self.model_name,
                contents="Test connection. Reply with 'OK'.",
            )
            elapsed_ms = int((time.time() - start) * 1000)
            if getattr(response, "text", None):
                return {
                    "connected": True,
                    "message": f"Connected to {self.model_name}",
                    "response_time": f"{elapsed_ms} ms",
                }
            return {
                "connected": False,
                "error": "Empty response received",
                "suggestion": "Retry or verify model availability.",
            }
        except (ConnectionError, OSError) as exc:
            msg = str(exc).lower()
            if "getaddrinfo failed" in msg:
                return {
                    "connected": False,
                    "error": "DNS resolution failed",
                    "suggestion": "Check internet connection and DNS settings.",
                }
            return {
                "connected": False,
                "error": f"Network error: {exc}",
                "suggestion": "Verify network connectivity.",
            }
        except APIError as exc:
            return {
                "connected": False,
                "error": f"API error: {exc}",
                "suggestion": "Verify GEMINI_API_KEY validity and quota.",
            }
        except Exception as exc:
            return {
                "connected": False,
                "error": f"Unexpected error: {exc}",
                "suggestion": "Check API configuration and logs.",
            }

    @staticmethod
    def _clean_json_text(raw: str) -> str:
        cleaned = raw.strip()
        if cleaned.startswith("```json"):
            cleaned = cleaned[7:]
        elif cleaned.startswith("```"):
            cleaned = cleaned[3:]
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
        return cleaned.strip()

    def analyze_message_content(self, message_body: str) -> Dict[str, Any]:
        """Analyze a single message for sentiment, risk level, topics, and summary."""
        if not self.is_available() or not message_body:
            return {
                "sentiment_score": 0.0,
                "risk_level": "unknown",
                "topics": "[]",
                "ai_summary": "AI analysis not available",
            }

        prompt = f"""
        Analyze this forensic communication record strictly based on its literal text:
        "{message_body}"

        Classify risk_level as one of: "critical", "high", "medium", "low".
        Determine sentiment_score from -1.0 (threatening/negative) to 1.0 (positive).
        Extract factual topics array. Do not invent facts outside the text.

        Respond with JSON only:
        {{"sentiment_score": -0.3, "risk_level": "high", "topics": ["drugs", "money"], "summary": "Brief factual description"}}
        """

        for attempt in range(2):
            try:
                response = self.client.models.generate_content(
                    model=self.model_name,
                    contents=prompt,
                )
                if getattr(response, "text", None):
                    try:
                        result = json.loads(self._clean_json_text(response.text))
                        return {
                            "sentiment_score": float(result.get("sentiment_score", 0.0)),
                            "risk_level": str(result.get("risk_level", "unknown")).lower(),
                            "topics": json.dumps(result.get("topics", [])),
                            "ai_summary": result.get("summary", "Analysis completed"),
                        }
                    except json.JSONDecodeError:
                        return self._extract_analysis_from_text(response.text, message_body)
            except (APIError, ConnectionError, OSError):
                if attempt == 0:
                    time.sleep(1.5)
            except Exception:
                if attempt == 0:
                    time.sleep(1.0)

        return {
            "sentiment_score": 0.0,
            "risk_level": "unknown",
            "topics": "[]",
            "ai_summary": "Analysis failed",
        }

    def _extract_analysis_from_text(self, ai_response: str, original_message: str) -> Dict[str, Any]:
        """Fallback parser when model returns non-JSON text."""
        lower = ai_response.lower()
        if any(w in lower for w in ("critical", "illegal", "criminal")):
            risk = "critical"
        elif any(w in lower for w in ("high", "suspicious", "concerning")):
            risk = "high"
        elif any(w in lower for w in ("medium", "moderate")):
            risk = "medium"
        else:
            risk = "low"

        return {
            "sentiment_score": 0.0,
            "risk_level": risk,
            "topics": json.dumps(["general"]),
            "ai_summary": ai_response[:160],
        }

    def analyze_image(self, image_path: str) -> Dict[str, Any]:
        """Analyze an image artifact for objects, visible text (OCR), faces, and forensic risk."""
        if not self.is_available() or not os.path.isfile(image_path):
            return {
                "ai_description": "AI analysis not available",
                "detected_objects": "[]",
                "contains_text": "",
                "faces_detected": 0,
                "risk_level": "unknown",
                "tags": "[]",
            }

        try:
            mime_type, _ = mimetypes.guess_type(image_path)
            if not mime_type or not mime_type.startswith("image/"):
                mime_type = "image/jpeg"

            with open(image_path, "rb") as image_file:
                image_data = base64.b64encode(image_file.read()).decode("utf-8")

            prompt = """
            Analyze this forensic image artifact objectively. Only report what is visibly present.
            Return valid JSON only with keys:
            - description: concise factual visual description
            - objects: list of visible objects
            - text: any readable text/OCR in the image (empty string if none)
            - faces: integer count of visible faces
            - risk_level: "low", "medium", "high", or "critical"
            - tags: list of factual tags
            """

            response = self.client.models.generate_content(
                model=self.model_name,
                contents=[
                    {"text": prompt},
                    {"inline_data": {"mime_type": mime_type, "data": image_data}},
                ],
            )
            if getattr(response, "text", None):
                try:
                    result = json.loads(self._clean_json_text(response.text))
                    return {
                        "ai_description": result.get("description", "Image analyzed"),
                        "detected_objects": json.dumps(result.get("objects", [])),
                        "contains_text": result.get("text", ""),
                        "faces_detected": int(result.get("faces", 0) or 0),
                        "risk_level": str(result.get("risk_level", "low")).lower(),
                        "tags": json.dumps(result.get("tags", [])),
                    }
                except json.JSONDecodeError:
                    return {
                        "ai_description": response.text[:250],
                        "detected_objects": "[]",
                        "contains_text": "",
                        "faces_detected": 0,
                        "risk_level": "unknown",
                        "tags": "[]",
                    }
        except Exception as exc:
            print(f"Error analyzing image {image_path}: {exc}")

        return {
            "ai_description": "Image analysis failed",
            "detected_objects": "[]",
            "contains_text": "",
            "faces_detected": 0,
            "risk_level": "unknown",
            "tags": "[]",
        }

    def natural_language_to_query(self, user_query: str, available_data: Dict[str, Any]) -> Dict[str, Any]:
        """Convert natural language investigation query into structured action JSON."""
        if not self.is_available():
            return {"action": "ai_unavailable", "fallback": True}

        data_context = (
            f"Messages: {available_data.get('message_count', 0)}, "
            f"Contacts: {available_data.get('contact_count', 0)}, "
            f"Calls: {available_data.get('call_count', 0)}"
        )
        prompt = f"""
        Convert this forensic query into JSON: {{"action": "...", "identifier": "..."}}
        Query: "{user_query}"
        Context: {data_context}
        Valid actions: suspicious_messages, messages_from, calls_with, foreign_calls,
        recent_messages, recent_calls, find_contact, all_media, suspicious_media,
        media_with_faces, pattern_analysis, risk_assessment, relationship_mapping.
        Return JSON only.
        """
        try:
            response = self.client.models.generate_content(model=self.model_name, contents=prompt)
            if getattr(response, "text", None):
                result = json.loads(self._clean_json_text(response.text))
                result["ai_processed"] = True
                return result
        except Exception:
            pass
        return {"action": "ai_failed", "fallback": True}

    def build_grounded_evidence_context(
        self,
        session: Session,
        user_query: str = "",
        case_id: Optional[int] = None,
        analysis_file: str = "analysis.txt",
        max_chars: int = 28000,
    ) -> str:
        """Assemble a factual, citation-ready forensic evidence packet from SQLite."""
        metrics = get_dashboard_metrics(session, case_id)
        counts = metrics["counts"]
        lookup = build_contact_lookup(session, case_id)
        findings = compute_suspicious_findings(session, case_id)

        def _q(model):
            stmt = select(model)
            return stmt.where(model.case_id == case_id) if case_id is not None else stmt

        case_obj = session.exec(select(Case).where(Case.id == case_id)).first() if case_id else session.exec(select(Case)).first()
        lines: List[str] = []

        if case_obj:
            lines.append(
                f"=== CASE METADATA ===\n"
                f"Case: {case_obj.case_name} | Device: {case_obj.device_name or 'N/A'} | "
                f"Owner: {case_obj.owner or 'N/A'} | Extraction: {case_obj.extraction_date or 'N/A'}"
            )

        lines.append(
            f"\n=== DATABASE RECORD COUNTS ===\n"
            f"Messages={counts['messages']}, Calls={counts['calls']}, Contacts={counts['contacts']}, "
            f"Media={counts['media']}, Locations={counts['locations']}, Wi-Fi={counts['wifi']}, "
            f"Incidents={counts['incidents']}, High/Critical Findings={counts['high_critical']}\n"
            f"Risk Distribution: {json.dumps(metrics['risk_distribution'])}\n"
            f"Top Flagged Keywords: {json.dumps(metrics['top_keywords'])}"
        )

        # Incidents
        incidents = session.exec(_q(Incident)).all()
        if incidents:
            lines.append("\n=== RECORDED INCIDENTS ===")
            for inc in incidents:
                lines.append(
                    f"INC #{inc.id} [{inc.timestamp}] ({inc.incident_type}, risk={inc.risk_level}): "
                    f"{inc.detail} | phones={inc.related_phones or 'none'} | "
                    f"location={inc.location or 'none'} | media={inc.media_ref or 'none'}"
                )

        # Flagged findings
        if findings:
            lines.append("\n=== FLAGGED EVIDENCE RECORDS (HIGH/CRITICAL) ===")
            for f in findings[:60]:
                lines.append(
                    f"{f['evidence_ref']} [{f['timestamp']}] ({f['severity'].upper()}) "
                    f"{f['parties']} | {f['summary']} | Basis: {f['explanation']}"
                )

        # Query-relevant records (direct keyword match against messages/calls/contacts/media)
        tokens = [t.lower() for t in re.findall(r"[A-Za-z0-9_+]{3,}", user_query or "") if t.lower() not in {
            "what", "who", "when", "where", "which", "about", "there", "these", "those", "have", "with", "from", "this", "that", "find", "show", "suspicious"
        }]
        if tokens:
            lines.append(f"\n=== QUERY-MATCHED RECORDS (terms: {', '.join(tokens[:8])}) ===")
            matched_msgs = 0
            for m in session.exec(_q(Message)).all():
                hay = f"{m.sender} {m.receiver} {m.body} {m.source}".lower()
                if any(tok in hay for tok in tokens):
                    lines.append(
                        f"MSG #{m.id} [{m.timestamp}] ({m.source or 'msg'}, risk={m.risk_level}) "
                        f"{resolve_party_label(m.sender, lookup)} -> {resolve_party_label(m.receiver, lookup)}: {m.body}"
                    )
                    matched_msgs += 1
                    if matched_msgs >= 35:
                        break

            matched_calls = 0
            for c in session.exec(_q(Call)).all():
                hay = f"{c.caller} {c.callee} {c.type}".lower()
                if any(tok in hay for tok in tokens):
                    lines.append(
                        f"CALL #{c.id} [{c.timestamp}] ({c.type}, {c.duration}s, risk={c.risk_level}) "
                        f"{resolve_party_label(c.caller, lookup)} -> {resolve_party_label(c.callee, lookup)}"
                    )
                    matched_calls += 1
                    if matched_calls >= 20:
                        break

        # Sample of Wi-Fi & Location range
        locs = session.exec(_q(LocationLog)).all()
        if locs:
            lines.append(
                f"\n=== LOCATION LOG SUMMARY ({len(locs)} pings) ===\n"
                f"Span: {locs[0].timestamp} to {locs[-1].timestamp} | "
                f"First: ({locs[0].latitude:.5f}, {locs[0].longitude:.5f}) | "
                f"Last: ({locs[-1].latitude:.5f}, {locs[-1].longitude:.5f})"
            )

        wifis = session.exec(_q(WifiLog)).all()
        if wifis:
            lines.append("\n=== WI-FI LOGS ===")
            for w in wifis[:20]:
                lines.append(f"WIFI #{w.id} [{w.timestamp}] SSID={w.ssid} BSSID={w.bssid}")

        # Media summary
        media_files = session.exec(_q(MediaFile)).all()
        analyzed_media = [mf for mf in media_files if mf.ai_description or mf.contains_text or (mf.risk_level in {"high", "critical"})]
        if analyzed_media:
            lines.append("\n=== ANALYZED MEDIA ARTIFACTS ===")
            for mf in analyzed_media[:25]:
                lines.append(
                    f"MEDIA #{mf.id} ({mf.filename}, {mf.file_type}, risk={mf.risk_level}, "
                    f"linked_msg={mf.message_id or 'none'}): {mf.ai_description or ''}"
                )

        # Optional preanalyzer report excerpt
        if os.path.isfile(analysis_file):
            try:
                raw_report = Path(analysis_file).read_text(encoding="utf-8")
                marker = "### COMPREHENSIVE AI ANALYSIS OF ALL DATA ###"
                if marker in raw_report:
                    excerpt = raw_report.split(marker, 1)[1][:4000]
                    lines.append(f"\n=== PRE-ANALYZER REPORT EXCERPT ===\n{excerpt}")
            except Exception:
                pass

        combined = "\n".join(lines)
        return combined[:max_chars]

    def investigate_with_evidence(
        self,
        user_query: str,
        evidence_context: str,
        chat_history: Optional[List[Dict[str, str]]] = None,
    ) -> str:
        """Answer an investigation query strictly grounded in database evidence."""
        if not self.is_available():
            return (
                "AI Investigation Assistant is offline because no valid Gemini API key is configured. "
                "You can still use offline forensic analytics, Timeline Analysis, Network Analysis, and Keyword Intelligence."
            )

        history_text = ""
        if chat_history:
            recent = chat_history[-6:]
            history_text = "\n".join(f"{m['role'].upper()}: {m['content'][:400]}" for m in recent)

        prompt = f"""
You are a Senior Digital Forensics Investigator assisting law enforcement.

STRICT GROUNDING RULES:
1. Base every statement ONLY on the provided FORENSIC EVIDENCE CONTEXT.
2. NEVER invent phone numbers, names, timestamps, message contents, or motives.
3. If the evidence does not contain enough information to answer, state explicitly: "Insufficient evidence in the extracted dataset."
4. Cite exact record identifiers (e.g., MSG #12, CALL #45, INC #1, LOC #3, WIFI #1, MEDIA #6) for every factual claim.
5. Clearly separate VERIFIED EVIDENCE from ANALYTICAL OBSERVATIONS and AI INTERPRETATION.

PRIOR CONVERSATION (if any):
{history_text or "None"}

INVESTIGATOR QUERY:
"{user_query}"

FORENSIC EVIDENCE CONTEXT:
{evidence_context}

Respond in concise, structured Markdown with these sections:
**Verified Evidence:**
- [Fact with exact record citation, timestamp, and parties]

**Analytical Observations:**
- [Patterns, frequencies, or correlations observed directly in the cited records]

**AI Interpretation & Risk Level:** [Critical / High / Medium / Low / Informational]
- [Careful forensic assessment clearly labeled as interpretation, not established fact]

**Recommended Next Steps:**
1. [Actionable investigative step]
2. [Actionable investigative step]
"""

        for attempt in range(3):
            try:
                response = self.client.models.generate_content(
                    model=self.model_name,
                    contents=prompt,
                )
                if getattr(response, "text", None):
                    return response.text
                return "No response received from Gemini AI service. Please retry."
            except APIError as exc:
                if attempt == 2:
                    return f"AI Service Error: {exc}. Please verify your API key and quota in Settings."
                time.sleep(2)
            except (ConnectionError, OSError) as exc:
                if attempt == 2:
                    return f"Network Connection Error while reaching Gemini AI: {exc}"
                time.sleep(2.5)
            except Exception as exc:
                if attempt == 2:
                    return f"Unexpected Investigation Error: {exc}"
                time.sleep(1)

        return "Unable to complete AI investigation after multiple attempts."

    def investigate_analysis(self, user_query: str, analysis_content: str) -> str:
        """Backward-compatible wrapper preserving original method signature."""
        return self.investigate_with_evidence(user_query, analysis_content)

    def generate_executive_summary(self, evidence_context: str) -> str:
        """Generate an executive forensic summary clearly distinguishing evidence from interpretation."""
        if not self.is_available():
            return "AI executive summary unavailable (offline mode)."
        prompt = f"""
Summarize the following digital forensics case evidence for an investigation report.
Strictly cite record IDs (MSG #, CALL #, INC #, MEDIA #). Do not fabricate any facts.
Separate into:
1. Verified Evidence Highlights
2. Analytical Observations
3. AI-Generated Risk Interpretation (explicitly labeled as analytical interpretation)

EVIDENCE:
{evidence_context[:24000]}
"""
        try:
            response = self.client.models.generate_content(model=self.model_name, contents=prompt)
            if getattr(response, "text", None):
                return response.text
        except Exception as exc:
            return f"AI summary generation failed: {exc}"
        return "AI summary could not be generated."
