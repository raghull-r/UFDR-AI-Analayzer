"""Streamlit AppTest verification across all 10 navigation pages and interactions."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


class StreamlitUITests(unittest.TestCase):
    """Verify every page renders without exceptions and interactive flows work."""

    def test_all_pages_render_and_interact(self) -> None:
        cwd = os.getcwd()
        os.chdir(PROJECT_ROOT)
        try:
            at = AppTest.from_file(str(PROJECT_ROOT / "streamlit_app.py"), default_timeout=25)
            at.run()
            self.assertFalse(at.exception, f"Dashboard exception: {at.exception}")

            nav_keys = [
                "nav_dashboard",
                "nav_cases",
                "nav_evidence",
                "nav_timeline",
                "nav_network",
                "nav_ai",
                "nav_media",
                "nav_search",
                "nav_reports",
                "nav_settings",
            ]

            for nav_key in nav_keys:
                btn = next((b for b in at.button if b.key == nav_key), None)
                self.assertIsNotNone(btn, f"Missing sidebar nav button: {nav_key}")
                btn.click().run()
                self.assertFalse(at.exception, f"Exception on {nav_key}: {at.exception}")

            # Verify interactive SHA-256 verification button on Case Management
            next(b for b in at.button if b.key == "nav_cases").click().run()
            verify_btn = next((b for b in at.button if b.key == "verify_integrity_btn"), None)
            self.assertIsNotNone(verify_btn)
            verify_btn.click().run()
            self.assertFalse(at.exception, f"Exception after verify_integrity_btn: {at.exception}")

            # Verify interactive Keyword Intelligence search
            next(b for b in at.button if b.key == "nav_search").click().run()
            q_input = next((t for t in at.text_input if t.key == "kw_query"), None)
            self.assertIsNotNone(q_input)
            q_input.set_value("cash").run()
            self.assertFalse(at.exception, f"Exception after keyword search: {at.exception}")

            # Verify Report Preview generation
            next(b for b in at.button if b.key == "nav_reports").click().run()
            prev_btn = next((b for b in at.button if b.key == "rep_preview_btn"), None)
            self.assertIsNotNone(prev_btn)
            prev_btn.click().run()
            self.assertFalse(at.exception, f"Exception after rep_preview_btn: {at.exception}")
        finally:
            os.chdir(cwd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
