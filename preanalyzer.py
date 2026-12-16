"""UFDR Pre-Analyzer - Bulk AI Analysis & SQLite Enrichment System."""

from __future__ import annotations

import os
import sys
from datetime import datetime
from typing import List

from sqlmodel import Session, select

from ai_analyzer import AIAnalyzer
from models import Call, Contact, Incident, MediaFile, Message, ensure_schema, get_engine


class UFDRPreAnalyzer:
    """Pre-analyzes UFDR data, updates MediaFile AI fields, and writes analysis.txt."""

    def __init__(self, analysis_file: str = "analysis.txt"):
        self.analysis_file = analysis_file
        self.ai_analyzer = AIAnalyzer()
        self.engine = get_engine()
        ensure_schema(self.engine)

    def run_complete_analysis(self, skip_images: bool = False, interactive: bool = True) -> bool:
        """Run complete analysis of all UFDR data."""
        print("UFDR PRE-ANALYZER - Starting Complete Analysis")
        print("=" * 60)

        if not self.ai_analyzer.is_available():
            print("AI Analyzer not available! Configure GEMINI_API_KEY or apikey.txt.")
            return False

        report_lines: List[str] = [
            "=== UFDR COMPREHENSIVE AI ANALYSIS REPORT ===\n",
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n",
            "=" * 60 + "\n\n",
        ]

        with Session(self.engine) as session:
            print("Step 1: Analyzing extracted text & incident data with AI...")
            report_lines.extend(self._analyze_all_text_data(session))

            if not skip_images:
                media_files = session.exec(select(MediaFile)).all()
                image_files = [mf for mf in media_files if mf.file_type == "image"]
                if image_files:
                    proceed = True
                    if interactive:
                        while True:
                            choice = input(
                                f"Found {len(image_files)} images. Analyze with Gemini Vision? (y/n): "
                            ).lower().strip()
                            if choice in ("y", "yes"):
                                proceed = True
                                break
                            if choice in ("n", "no"):
                                proceed = False
                                break
                    if proceed:
                        print("Step 2: Analyzing images and saving metadata to SQLite...")
                        report_lines.extend(self._analyze_all_images(session))
                    else:
                        report_lines.append("### IMAGE ANALYSIS ###\nImage analysis skipped by user.\n\n")
                else:
                    report_lines.append("### IMAGE ANALYSIS ###\nNo image files found in database.\n\n")
            else:
                report_lines.append("### IMAGE ANALYSIS ###\nImage analysis skipped via flag.\n\n")

        report_content = "".join(report_lines)
        try:
            with open(self.analysis_file, "w", encoding="utf-8") as f:
                f.write(report_content)
            print(f"Complete analysis saved to: {self.analysis_file} ({len(report_content):,} chars)")
            return True
        except Exception as exc:
            print(f"Error saving report: {exc}")
            return False

    def _analyze_all_text_data(self, session: Session) -> List[str]:
        report: List[str] = []
        messages = session.exec(select(Message)).all()
        calls = session.exec(select(Call)).all()
        contacts = session.exec(select(Contact)).all()
        incidents = session.exec(select(Incident)).all()

        report.append("### RAW DATA DUMP ###\n\n")
        report.append(f"=== ALL MESSAGES ({len(messages)} total) ===\n")
        for msg in sorted(messages, key=lambda x: x.timestamp or ""):
            report.append(
                f"MSG #{msg.id}: [{msg.timestamp}] ({msg.source or 'msg'}) {msg.sender} -> {msg.receiver}\n"
            )
            report.append(f"Content: {msg.body}\n")
            report.append("-" * 40 + "\n")

        report.append(f"\n=== ALL CALLS ({len(calls)} total) ===\n")
        for call in sorted(calls, key=lambda x: x.timestamp or ""):
            report.append(f"CALL #{call.id}: [{call.timestamp}] {call.caller} -> {call.callee}\n")
            report.append(f"Duration: {call.duration}s | Type: {call.type}\n")
            report.append("-" * 40 + "\n")

        report.append(f"\n=== ALL CONTACTS ({len(contacts)} total) ===\n")
        for contact in contacts:
            report.append(f"CONTACT #{contact.id}: {contact.name} | Phone: {contact.phone}\n")
            report.append(f"Email: {contact.email or 'N/A'} | Notes: {contact.notes or 'N/A'}\n")
            report.append("-" * 40 + "\n")

        if incidents:
            report.append(f"\n=== INCIDENTS ({len(incidents)} total) ===\n")
            for inc in incidents:
                report.append(f"INC #{inc.id}: [{inc.timestamp}] {inc.incident_type} - {inc.detail}\n")

        report.append("\n" + "=" * 60 + "\n\n")
        data_summary = self._create_comprehensive_data_summary(messages, calls, contacts)

        prompt = f"""
You are a Senior Digital Forensics Analyst examining UFDR extracted evidence.
Analyze ONLY the supplied dataset and cite exact record IDs (MSG #, CALL #, CONTACT #).
Do not invent facts. Separate Verified Evidence from Analytical Observations and AI Interpretation.

{data_summary}
"""
        try:
            if self.ai_analyzer.client:
                response = self.ai_analyzer.client.models.generate_content(
                    model=self.ai_analyzer.model_name,
                    contents=prompt,
                )
                ai_analysis = getattr(response, "text", None) or str(response)
                report.append("### COMPREHENSIVE AI ANALYSIS OF ALL DATA ###\n\n")
                report.append(ai_analysis)
                report.append("\n\n" + "=" * 60 + "\n\n")
        except Exception as exc:
            report.append("### COMPREHENSIVE AI ANALYSIS ###\n\n")
            report.append(f"AI analysis failed: {exc}\n\n")
            report.append("=" * 60 + "\n\n")

        return report

    def _analyze_all_images(self, session: Session) -> List[str]:
        report: List[str] = ["### INDIVIDUAL IMAGE ANALYSIS ###\n\n"]
        media_files = session.exec(select(MediaFile)).all()
        image_files = [mf for mf in media_files if mf.file_type == "image"]

        if not image_files:
            report.append("No image files found in database.\n\n")
            return report

        analyzed_count = 0
        for idx, media_file in enumerate(image_files, 1):
            report.append(f"--- IMAGE {idx} (MEDIA #{media_file.id}): {media_file.filename} ---\n")
            if media_file.file_path and os.path.isfile(media_file.file_path):
                try:
                    analysis = self.ai_analyzer.analyze_image(media_file.file_path)
                    media_file.ai_description = analysis.get("ai_description")
                    media_file.detected_objects = analysis.get("detected_objects")
                    media_file.contains_text = analysis.get("contains_text")
                    media_file.faces_detected = analysis.get("faces_detected", 0)
                    media_file.risk_level = analysis.get("risk_level", "low")
                    media_file.tags = analysis.get("tags")
                    session.add(media_file)

                    report.append(f"AI Description: {media_file.ai_description}\n")
                    report.append(f"Detected Objects: {media_file.detected_objects}\n")
                    report.append(f"Contains Text: {media_file.contains_text}\n")
                    report.append(f"Faces Detected: {media_file.faces_detected}\n")
                    report.append(f"Risk Level: {media_file.risk_level}\n")
                    analyzed_count += 1
                except Exception as exc:
                    report.append(f"Analysis Error: {exc}\n")
            else:
                report.append("File Status: File not found on disk\n")
            report.append("\n")

        session.commit()
        report.append(f"IMAGE ANALYSIS SUMMARY: {analyzed_count}/{len(image_files)} analyzed\n\n")
        return report

    def _create_comprehensive_data_summary(self, messages, calls, contacts) -> str:
        summary: List[str] = [f"=== ALL MESSAGES ({len(messages)}) ===\n"]
        for msg in sorted(messages, key=lambda x: x.timestamp or ""):
            summary.append(
                f"MSG #{msg.id}: [{msg.timestamp}] ({msg.source or 'msg'}) {msg.sender} -> {msg.receiver}: {msg.body}\n"
            )

        summary.append(f"\n=== ALL CALLS ({len(calls)}) ===\n")
        for call in sorted(calls, key=lambda x: x.timestamp or ""):
            summary.append(
                f"CALL #{call.id}: [{call.timestamp}] {call.caller} -> {call.callee} ({call.duration}s, {call.type})\n"
            )

        summary.append(f"\n=== ALL CONTACTS ({len(contacts)}) ===\n")
        for contact in contacts:
            summary.append(
                f"CONTACT #{contact.id}: {contact.name} | {contact.phone} | {contact.email or 'No email'}\n"
            )
        return "".join(summary)


def main():
    skip_images = "--skip-images" in sys.argv
    non_interactive = "--no-prompt" in sys.argv or skip_images
    if not os.path.exists("ufdr.db"):
        print("Database not found! Run: python ingest_ufdr.py fake_ufdr")
        return
    analyzer = UFDRPreAnalyzer()
    analyzer.run_complete_analysis(skip_images=skip_images, interactive=not non_interactive)


if __name__ == "__main__":
    main()
