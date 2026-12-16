"""Comprehensive automated test suite for UFDR AI Analyzer."""

from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sqlmodel import Session, select  # noqa: E402

from ai_analyzer import AIAnalyzer  # noqa: E402
from forensic_analytics import (  # noqa: E402
    build_contact_network,
    build_unified_timeline,
    compute_suspicious_findings,
    create_network_figure,
    detect_unusual_sequences,
    find_duplicate_media,
    get_dashboard_metrics,
    highlight_text_safe,
    search_all_evidence,
)
from forensic_integrity import verify_case_integrity  # noqa: E402
from ingest_ufdr import ingest_from_folder  # noqa: E402
from models import (  # noqa: E402
    AuditLog,
    Call,
    Case,
    Contact,
    EvidenceArtifact,
    Incident,
    LocationLog,
    MediaFile,
    Message,
    ReportRecord,
    WifiLog,
    ensure_schema,
    get_engine,
    reset_engine,
)
from report_generator import (  # noqa: E402
    build_report_payload,
    generate_findings_csv_bytes,
    save_report_and_record,
)


class UFDRPlatformTests(unittest.TestCase):
    """End-to-end tests using an isolated temporary SQLite DB and sample dataset."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="ufdr_test_")
        self.db_path = os.path.join(self.tmp_dir, "test_ufdr.db")
        os.environ["UFDR_DB_PATH"] = self.db_path
        reset_engine()
        self.sample_dir = str(PROJECT_ROOT / "fake_ufdr")

    def tearDown(self) -> None:
        reset_engine()
        os.environ.pop("UFDR_DB_PATH", None)
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_01_full_ingestion_and_idempotency(self) -> None:
        summary = ingest_from_folder(self.sample_dir)
        self.assertEqual(summary["contacts"], 60)
        self.assertEqual(summary["messages"], 320)
        self.assertEqual(summary["calls"], 120)
        self.assertEqual(summary["media"], 31)
        self.assertEqual(summary["locations"], 30)
        self.assertEqual(summary["wifi"], 2)
        self.assertEqual(summary["incidents"], 5)
        self.assertGreaterEqual(summary["artifacts"], 37)

        # Re-ingesting same folder should replace cleanly without doubling rows
        summary2 = ingest_from_folder(self.sample_dir)
        self.assertEqual(summary2["case_id"], summary["case_id"])

        engine = get_engine()
        with Session(engine) as sess:
            self.assertEqual(len(sess.exec(select(Message)).all()), 320)
            self.assertEqual(len(sess.exec(select(Call)).all()), 120)
            self.assertEqual(len(sess.exec(select(Contact)).all()), 60)
            self.assertEqual(len(sess.exec(select(MediaFile)).all()), 31)
            self.assertEqual(len(sess.exec(select(LocationLog)).all()), 30)
            self.assertEqual(len(sess.exec(select(WifiLog)).all()), 2)
            self.assertEqual(len(sess.exec(select(Incident)).all()), 5)

            # Verify previously dropped fields are now populated
            sample_msg = sess.exec(select(Message).where(Message.source.is_not(None))).first()
            self.assertIsNotNone(sample_msg)
            sample_call = sess.exec(select(Call).where(Call.type.is_not(None))).first()
            self.assertIsNotNone(sample_call)
            sample_img = sess.exec(select(MediaFile).where(MediaFile.file_type == "image")).first()
            self.assertIsNotNone(sample_img.sha256_hash)
            self.assertGreater(sample_img.width or 0, 0)

    def test_02_legacy_schema_migration(self) -> None:
        legacy_db = os.path.join(self.tmp_dir, "legacy.db")
        conn = sqlite3.connect(legacy_db)
        conn.execute("CREATE TABLE contact (id INTEGER PRIMARY KEY, name TEXT, phone TEXT, email TEXT, notes TEXT)")
        conn.execute(
            "CREATE TABLE message (id INTEGER PRIMARY KEY, timestamp TEXT, sender TEXT, receiver TEXT, body TEXT, source TEXT, attachments TEXT, sentiment_score REAL, risk_level TEXT, topics TEXT, ai_summary TEXT)"
        )
        conn.execute(
            "CREATE TABLE call (id INTEGER PRIMARY KEY, timestamp TEXT, caller TEXT, callee TEXT, duration INTEGER, type TEXT, risk_level TEXT, call_pattern TEXT)"
        )
        conn.execute(
            "CREATE TABLE mediafile (id INTEGER PRIMARY KEY, filename TEXT, file_path TEXT, file_type TEXT, message_id INTEGER, ai_description TEXT, detected_objects TEXT, contains_text TEXT, faces_detected INTEGER, risk_level TEXT, tags TEXT)"
        )
        conn.commit()
        conn.close()

        os.environ["UFDR_DB_PATH"] = legacy_db
        reset_engine()
        engine = get_engine()
        ensure_schema(engine)

        conn2 = sqlite3.connect(legacy_db)
        cols = [r[1] for r in conn2.execute("PRAGMA table_info(mediafile)").fetchall()]
        conn2.close()
        self.assertIn("sha256_hash", cols)
        self.assertIn("case_id", cols)

    def test_03_integrity_verification_and_tamper_detection(self) -> None:
        # Copy minimal folder into tmp_dir so fake_ufdr is never modified
        copy_dir = os.path.join(self.tmp_dir, "ufdr_copy")
        shutil.copytree(self.sample_dir, copy_dir)
        summary = ingest_from_folder(copy_dir)

        engine = get_engine()
        with Session(engine) as sess:
            ok_rep = verify_case_integrity(sess, case_id=summary["case_id"])
            self.assertEqual(ok_rep["overall_status"], "verified")
            self.assertEqual(ok_rep["counts"]["modified"], 0)
            self.assertEqual(ok_rep["counts"]["missing"], 0)

        # Simulate tampering on the temporary copy only
        tamper_file = os.path.join(copy_dir, "incidents.json")
        with open(tamper_file, "a", encoding="utf-8") as f:
            f.write("\n")

        with Session(engine) as sess:
            bad_rep = verify_case_integrity(sess, case_id=summary["case_id"])
            self.assertEqual(bad_rep["overall_status"], "compromised")
            self.assertEqual(bad_rep["counts"]["modified"], 1)

    def test_04_analytics_timeline_network_and_search(self) -> None:
        summary = ingest_from_folder(self.sample_dir)
        cid = summary["case_id"]
        engine = get_engine()

        with Session(engine) as sess:
            metrics = get_dashboard_metrics(sess, cid)
            self.assertEqual(metrics["counts"]["messages"], 320)
            self.assertGreater(metrics["counts"]["high_critical"], 0)

            findings = compute_suspicious_findings(sess, cid)
            self.assertGreater(len(findings), 5)

            timeline = build_unified_timeline(sess, cid)
            # 320 msgs + 120 calls + 30 locs + 2 wifi + 5 incidents = 477
            self.assertEqual(len(timeline), 477)
            sequences = detect_unusual_sequences(timeline)
            self.assertIsInstance(sequences, list)

            net = build_contact_network(sess, cid)
            self.assertGreater(len(net["nodes"]), 10)
            self.assertGreater(len(net["edges"]), 10)
            fig = create_network_figure(net["graph"])
            self.assertGreaterEqual(len(fig.data), 3)

            search_res = search_all_evidence(sess, search_term="cash", case_id=cid)
            self.assertGreater(len(search_res), 0)

            safe_html = highlight_text_safe("<script>alert('cash')</script>", "cash")
            self.assertNotIn("<script>", safe_html)
            self.assertIn("<mark", safe_html)

            dups = find_duplicate_media(sess, cid)
            self.assertIsInstance(dups, list)

    def test_05_reports_and_ai_grounding(self) -> None:
        summary = ingest_from_folder(self.sample_dir)
        cid = summary["case_id"]
        engine = get_engine()
        ai = AIAnalyzer(runtime_api_key="")  # Safe offline test

        with Session(engine) as sess:
            ctx = ai.build_grounded_evidence_context(sess, "What suspicious messages mention weed?", case_id=cid)
            self.assertIn("INC #", ctx)
            self.assertIn("MSG #", ctx)

            payload = build_report_payload(sess, case_id=cid, ai_analyzer=ai, include_ai_summary=False)
            csv_bytes = generate_findings_csv_bytes(payload["findings"])
            self.assertIn(b"evidence_ref", csv_bytes)

            rec = save_report_and_record(sess, payload, reports_dir=os.path.join(self.tmp_dir, "reports"))
            self.assertTrue(os.path.isfile(rec.file_path))
            self.assertGreater(os.path.getsize(rec.file_path), 1500)
            self.assertTrue(os.path.isfile(rec.csv_path))

            audits = sess.exec(select(AuditLog)).all()
            self.assertGreaterEqual(len(audits), 2)
            reports = sess.exec(select(ReportRecord)).all()
            self.assertEqual(len(reports), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
