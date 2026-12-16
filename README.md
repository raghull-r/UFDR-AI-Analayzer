# UFDR AI Analyzer

**AI-Powered Digital Forensics Investigation and Evidence Analysis Platform**

UFDR AI Analyzer is a Python and Streamlit application for reviewing structured data exported from mobile-device forensic extractions. It imports contacts, messages, calls, media, system logs, and incident records into a local SQLite database, then provides deterministic analysis, evidence search, timeline and relationship views, integrity checks, optional Gemini-assisted analysis, and report exports.

> **Project status:** Student/hackathon project. It is not a certified forensic suite, and its analysis is not a substitute for validated forensic procedures or expert judgment.

## Overview

Mobile extractions can contain many different record types. Reviewing them separately makes it harder to find relevant communications, correlate events, and keep a clear record of investigative actions. This project brings supported extracted records into one local application so an investigator can search, review, correlate, and export findings from a case.

### Objectives

- Provide a single interface for exploring supported UFDR extraction data.
- Apply transparent, deterministic keyword and time-based scoring alongside record-level review.
- Correlate communications and events using a shared timeline and contact network.
- Record SHA-256 baselines for imported files and allow later integrity checks.
- Offer optional, evidence-context-based assistance through Google Gemini while retaining offline analysis features.

## Features

- **Case import and management:** Ingest an extraction folder from the command line or UI; the UI also accepts ZIP archives.
- **Local evidence database:** Store parsed records and case metadata in SQLite.
- **Deterministic analytics:** Apply keyword, odd-hour, call-frequency, and related-party rules to generate risk indicators.
- **Evidence exploration and search:** Review messages, calls, contacts, locations, Wi-Fi logs, incidents, and media; filter and export search results.
- **Timeline and network analysis:** View chronological events and message/call relationships, with unusual-sequence indicators.
- **Integrity checks and audit events:** Calculate SHA-256 hashes for supported imported files, compare later file contents with those baselines, and log application actions.
- **Media metadata:** Record file size, MIME type, dimensions, EXIF data when available, and hash values.
- **Optional AI assistance:** Ask Gemini questions using a bounded evidence context, or request image analysis. Deterministic analysis remains available without a Gemini key.
- **Investigation reports:** Preview and export PDF reports and CSV findings; generated output may contain confidential evidence.

## Technology

| Area | Project dependencies / implementation |
| --- | --- |
| Frontend and application | Python, Streamlit |
| Data and database | SQLModel, SQLAlchemy, SQLite, JSON input |
| AI integration | Google Gemini through the `google-genai` SDK |
| Analytics and visualization | pandas, NetworkX, Plotly |
| Media metadata | Pillow |
| Report generation | fpdf2 and Python CSV utilities |
| Testing | Python `unittest` and Streamlit `AppTest` |

Dependencies are listed in [`requirements.txt`](requirements.txt).

## Architecture and data flow

```text
UFDR extraction folder / UI-uploaded ZIP
                 |
                 v
       ingest_ufdr.py + forensic_integrity.py
       Read supported JSON records and media;
       store records and SHA-256 baselines
                 |
                 v
              SQLite
                 |
        +--------+---------+
        |                  |
        v                  v
forensic_analytics.py   ai_analyzer.py (optional)
Rule-based scores,     Evidence context and Gemini
timeline, search,      requests when configured
network analytics             |
        +----------+-----------+
                   v
          Streamlit UI and reports
```

Ingestion expects an **already-extracted folder** with the JSON layout below; it does not parse a proprietary UFDR image format. The command-line importer accepts a folder path. ZIP extraction is provided by the Case Management UI before it calls the folder importer.

## Project layout

```text
.
├── streamlit_app.py           # Streamlit entry point and navigation
├── models.py                  # SQLModel tables, SQLite engine, schema setup
├── ingest_ufdr.py             # Folder ingestion and initial scoring
├── forensic_integrity.py      # SHA-256, media metadata, audit logging, ZIP extraction
├── forensic_analytics.py      # Rules, metrics, findings, timeline, network, search
├── ai_analyzer.py             # Gemini integration and evidence-context builder
├── preanalyzer.py             # Optional bulk AI analysis; writes analysis.txt
├── report_generator.py        # PDF/CSV report generation and report records
├── ui/
│   ├── components.py           # Shared Streamlit components
│   ├── icons.py                # Inline UI icons
│   ├── theme.py                # Streamlit and Plotly theme
│   ├── pages_primary.py        # Dashboard, cases, evidence, timeline, network
│   └── pages_secondary.py     # AI, media, search, reports, settings
├── .streamlit/
│   └── config.toml             # Theme and Streamlit browser settings
├── tests/
│   ├── test_platform.py        # Ingestion, database, analytics, integrity, reports
│   └── test_ui_apptest.py      # Streamlit page and interaction tests
├── fake_ufdr/                  # Included synthetic sample data used by tests
│   ├── contacts/contacts.json
│   ├── messages/messages.json
│   ├── calls/call_log.json
│   ├── system/{location_log,wifi_log}.json
│   ├── media/images/            # 30 sample images
│   ├── media/videos/            # Text placeholder; no video file included
│   ├── incidents.json
│   └── ufdr_manifest.json
├── screenshots/                # Existing project screenshots and SIH image
├── config.template.py           # Placeholder-only Gemini configuration template
├── apikey.template.txt          # Placeholder-only API-key template
├── requirements.txt
├── .gitignore
└── README.md
```

The local `.venv/` and `ufdr.db` are development artifacts and are intentionally not part of this layout.

## Sample extraction format

The included `fake_ufdr/` directory is labeled as synthetic and is used by the automated tests. Its current test-verified import contains **60 contacts, 320 messages, 120 calls, 30 location records, 2 Wi-Fi records, 5 incidents, and 31 media records** (30 images plus one text placeholder recognized as a video entry). The tests verify at least 37 hash baselines; the current sample import records 38.

Expected input paths include:

```text
extraction/
├── ufdr_manifest.json          # Optional device/case metadata
├── contacts/contacts.json
├── messages/messages.json
├── calls/call_log.json
├── system/location_log.json
├── system/wifi_log.json
├── incidents.json              # Optional pre-flagged incidents
└── media/
    ├── images/
    └── videos/
```

The importer reads the corresponding JSON files when present and registers supported media files from the `images` and `videos` folders. See the included sample files for record fields and formatting.

## Database

The application uses a local SQLite database named `ufdr.db` in the current working directory by default. Set `UFDR_DB_PATH` to select another database location. `models.py` creates the tables and includes limited additive column migrations for selected older tables.

| Table | Stored records |
| --- | --- |
| `case` | Case name, device/owner metadata, source folder, status, and record totals |
| `contact` | Extracted names, phone numbers, emails, and notes |
| `message` | SMS/messaging content, parties, source, attachments, and analysis fields |
| `call` | Call parties, timestamps, duration, type, and analysis fields |
| `mediafile` | Media paths, type, associated message, hashes, filesystem/image metadata, and optional AI fields |
| `locationlog` | GPS timestamps and coordinates |
| `wifilog` | Wi-Fi timestamps, SSIDs, and BSSIDs |
| `incident` | Imported incident type, detail, related identifiers, and references |
| `evidenceartifact` | Imported file path, size, SHA-256 baseline, and verification state |
| `auditlog` | Application action, category, timestamp, status, and optional case association |
| `reportrecord` | Generated report paths, metadata, and case association |

The database and generated reports can contain sensitive investigation information. They are excluded by `.gitignore`; keep local evidence and database backups in an appropriately protected location.

## Installation (Windows)

Prerequisites: Windows, Python 3.10 or newer recommended, and an internet connection to install packages. The automated test run for this documentation update used Python 3.11.9. Gemini is optional; a Google AI Studio API key is needed only for Gemini-backed functionality. The repository does not pin an exact Python version.

1. Clone the repository and open PowerShell in its root:

   ```powershell
   git clone <repository-url>
   cd ufdr-analyzer-sih25-main
   ```

2. Create and activate a virtual environment:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, allow it only for the current process, then activate:

   ```powershell
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process
   .\.venv\Scripts\Activate.ps1
   ```

3. Install the declared dependencies:

   ```powershell
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```

4. (Optional) Configure Gemini for the current PowerShell session:

   ```powershell
   $env:GEMINI_API_KEY = "your_api_key"
   ```

   The code also supports a local `config.py` or `apikey.txt`; these credential-bearing files are ignored by Git. The checked-in `config.template.py` and `apikey.template.txt` contain placeholders only. Do not replace the placeholders in those templates or commit actual credentials.

5. Ingest the included sample dataset from the project root:

   ```powershell
   python ingest_ufdr.py fake_ufdr
   ```

   This creates/updates the local `ufdr.db`. To import your own supported extracted folder, pass its path instead. The UI also provides folder import and ZIP upload.

6. Launch the Streamlit app:

   ```powershell
   streamlit run streamlit_app.py
   ```

   Open the local URL printed by Streamlit (normally `http://localhost:8501`). Keep the app local unless you have separately configured appropriate access controls.

### Optional bulk AI pre-analysis

After importing data and configuring Gemini, this command performs text analysis without image analysis:

```powershell
python preanalyzer.py --skip-images
```

It writes `analysis.txt`, which may contain raw case records and AI output; that file is ignored by Git. Running without `--skip-images` can also submit images for Gemini Vision analysis.

## Application modules

1. **Dashboard** — Case metrics, risk distribution, activity charts, priority findings, and recent audit events.
2. **Case Management** — Case selection, folder/ZIP import, deterministic re-scoring, SHA-256 verification, and audit-log review.
3. **Evidence Explorer** — Filterable messages, calls, contacts, location/Wi-Fi records, and incidents.
4. **Timeline Analysis** — Chronological messages, calls, locations, Wi-Fi records, and incidents with date/category/risk filters and unusual-sequence indicators.
5. **Network Analysis** — Contact relationships derived from communications, with graph and contact statistics.
6. **AI Investigation Assistant** — Evidence-context-based Gemini Q&A when configured; otherwise displays deterministic findings in offline mode.
7. **Media Explorer** — Media metadata, hashes, EXIF when present, linked records, duplicate checks, and optional Gemini Vision analysis.
8. **Keyword Intelligence** — Cross-category search with category, risk, contact, and date filters plus CSV export.
9. **Investigation Reports** — Report preview and PDF/CSV generation, including a report history stored in SQLite.
10. **Settings** — Gemini runtime key/model settings, connection check, database diagnostics, bulk pre-analysis, and deterministic re-scoring.

## Gemini integration

Gemini features use the Google `google-genai` client. The default model is `gemini-2.5-flash`; `GEMINI_MODEL` can override the default, and the Settings page lists selectable model names. A key can be provided for the current process using `GEMINI_API_KEY`, entered as a session runtime override in Settings, or loaded from the supported local `config.py` / `apikey.txt` locations. The key is not displayed in the Settings UI.

AI functionality is optional. Deterministic scoring, search, timeline/network analytics, integrity checks, and report generation can run without a Gemini key. The AI assistant builds context from database records and instructs the model to cite record IDs; generated content remains an interpretation and must be checked against source evidence. When enabled, relevant evidence text and images are sent to Google's Gemini service. Review applicable privacy, consent, retention, and legal requirements before using real case data with an external AI service.

## Tests

Run the test modules from the project root with the virtual environment active:

```powershell
python -m unittest tests\test_platform.py tests\test_ui_apptest.py -v
```

The platform tests cover sample ingestion and repeat ingestion, additive schema migration, hash verification/tamper detection, analytics/search, report output, and offline evidence-context building. The UI test exercises all ten navigation pages and selected interactions. The UI test uses the application's configured/default database; use a clean test workspace when you do not want it to interact with an existing local database. No live Gemini API request is required by these tests.

## Screenshots

Add current screenshots after reviewing them for case identifiers, phone numbers, locations, message content, paths, and other confidential data.

| Screen | Screenshot |
| --- | --- |
| Dashboard | *Placeholder — add a reviewed dashboard screenshot.* |
| Case Management and integrity | *Placeholder — add a reviewed case-management screenshot.* |
| Timeline and network analysis | *Placeholder — add reviewed analysis screenshots.* |
| Reports and media | *Placeholder — add reviewed report/media screenshots.* |

## Security, integrity, and privacy

- Use only data you are authorized to examine. Do not commit real evidence, uploaded archives, local databases, generated reports, API keys, or credentials.
- The sample directory is labeled synthetic, but its records include realistic-looking identifiers and locations and its media includes people. Confirm that every sample record and image is artificial and that you have redistribution rights before publishing the dataset.
- Hashing and verification compare local file contents with SHA-256 values recorded during import. This is useful for detecting changes, but is not a write blocker, signed chain of custody, or independently tamper-proof audit system.
- Gemini requests send relevant record context or images outside the local machine. Do not use this with confidential evidence without authorization and policy review.
- ZIP import has a path-containment check, but its implementation should be hardened and independently reviewed before processing untrusted archives. Do not treat it as a security boundary.
- The application has no built-in user authentication or role-based access control. Do not expose a running instance to an untrusted network.
- Risk scores and generated summaries are investigative aids, not proof of wrongdoing or legal conclusions. Verify all leads against original evidence.

## Limitations and future work

- Input support is for the project's structured extraction-folder JSON layout and supported media extensions; it is not a parser for proprietary UFDR containers or device images.
- The current app is a local, single-user Streamlit project with SQLite storage and no authentication or deployment hardening.
- Rule-based scoring is heuristic and may produce false positives or miss context. Gemini output can also be incorrect despite grounding instructions.
- SQLite schema updates are limited to the migrations implemented in `models.py`; there is no general migration framework.
- Potential follow-up work includes validated UFDR format adapters, stronger archive handling, a formal migration strategy, access controls, configurable evidence-retention policy, and documented/authorized AI data handling.

## Author

**Raghul R.**

