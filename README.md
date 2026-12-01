# 🛡️ SafeX — Digital File Access & Tampering Attribution System

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Streamlit-Dark%20SOC%20UI-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white" />
  <img src="https://img.shields.io/badge/Cybersecurity-Digital%20Forensics-00E5FF?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Apple%20Silicon-M1%20Verified-10B981?style=for-the-badge&logo=apple&logoColor=white" />
  <img src="https://img.shields.io/badge/Tests-9%2F9%20Passing-22C55E?style=for-the-badge&logo=pytest&logoColor=white" />
</p>

<p align="center">
  <b>Monitor. Investigate. Attribute. Secure.</b>
</p>

<p align="center">
  A full-stack Python cybersecurity &amp; digital forensics platform featuring real-time Watchdog filesystem monitoring, SHA-256 baseline integrity verification, honest OS user/process attribution, SQLite forensic persistence, and a 5-page dark-themed Streamlit SOC dashboard.
</p>

---

## 📌 Overview

**SafeX** is a cybersecurity and digital forensics system designed to detect unauthorized file creation, modification, renaming, and deletion, verify cryptographic integrity using **SHA-256**, correlate suspicious activity timelines, and export court/audit-ready **PDF, CSV, and JSON** investigation reports.

### Forensic Attribution Integrity Policy
Traditional monitors often guess or misattribute events. SafeX enforces **zero false attribution**:
- When an active process holds an open file descriptor to the target file (via `psutil.process_iter()`), SafeX records the **Process Name, PID, and OS Username** with `HIGH` confidence.
- When no open handle is present and kernel audit subsystems (`EndpointSecurity` / `auditd`) are not attached, SafeX explicitly records **`UNKNOWN`** alongside the file owner from `stat()`, preserving forensic honesty.

---

## 📸 Application Screenshots

### 1. Security Operations Overview
![SafeX Overview Dashboard](assets/screenshots/01_overview.png)

### 2. Live Filesystem Monitoring
![SafeX Live Monitoring](assets/screenshots/02_live_monitoring.png)

### 3. File Integrity & SHA-256 Verification
![SafeX File Integrity](assets/screenshots/03_file_integrity.png)

### 4. Digital Forensics Investigation Centre
![SafeX Investigation Centre](assets/screenshots/04_investigation_centre.png)

### 5. Forensic Reports & Export
![SafeX Reports Page](assets/screenshots/05_reports.png)

---

## 🏗️ System Architecture

```text
                       +---------------------------+
                       |   Monitored Directories   |
                       +-------------+-------------+
                                     |
                                     v
                       +---------------------------+
                       |  Watchdog FileMonitor     |
                       | (Create/Modify/Del/Move)  |
                       +-------------+-------------+
                                     |
                                     v
                       +---------------------------+
                       |      EventCollector       |
                       +-------------+-------------+
                                     |
            +------------------------+------------------------+
            |                        |                        |
            v                        v                        v
  +-------------------+   +--------------------+   +--------------------+
  | SHA-256 Integrity |   |   ProcessTracker   |   |   AuditAnalyzer    |
  | Baseline Checker  |   | (Psutil / UNKNOWN) |   | (Rules & Risk 0-100|
  +---------+---------+   +----------+---------+   +---------+----------+
            |                        |                        |
            +------------------------+------------------------+
                                     |
                                     v
                       +---------------------------+
                       |  SQLite (WAL) + JSONL Log |
                       +-------------+-------------+
                                     |
                                     v
             +-----------------------+-----------------------+
             |                                               |
             v                                               v
  +---------------------+                         +---------------------+
  | Streamlit Dark SOC  |                         | PDF / CSV / JSON    |
  | 5-Page Dashboard    |                         | Investigation Export|
  +---------------------+                         +---------------------+
```

---

## 📂 Project Structure

```text
SafeX/
├── app.py                              # Streamlit 5-page dark cybersecurity dashboard
├── main.py                             # Launcher (Streamlit UI or --headless CLI mode)
├── requirements.txt                    # Python dependencies
├── LICENSE
├── README.md
├── .streamlit/
│   └── config.toml                     # Dark SOC theme configuration
├── config/
│   └── settings.py                     # Paths, thresholds, ignored patterns
├── core/
│   ├── database.py                     # Thread-safe SQLite (WAL) manager
│   ├── integrity_checker.py            # SHA-256 hashing & baseline verification
│   ├── process_tracker.py              # Honest OS user/process attribution
│   ├── file_monitor.py                 # Watchdog observer + debouncing
│   └── event_collector.py              # Event enrichment & alert pipeline
├── forensic/
│   ├── hash_analyzer.py                # Hash diffing & tamper classification
│   ├── audit_analyzer.py               # Suspicious activity rules & risk scoring
│   ├── investigation.py                # Timeline correlation & case builder
│   └── report_generator.py             # ReportLab PDF, CSV, and JSON exporters
├── ui/
│   ├── styles.py                       # Custom dark cybersecurity CSS & KPI cards
│   ├── overview.py                     # Overview page
│   ├── live_monitoring.py              # Live Monitoring page
│   ├── file_integrity.py               # File Integrity page
│   ├── investigation_centre.py         # Investigation Centre page
│   └── reports_page.py                 # Reports page
├── sample_data/                        # Safe sample files for demonstration
├── scripts/
│   ├── demo_tamper.py                  # Live tampering demo & sample report generator
│   ├── capture_screenshots.py          # Playwright UI verification & screenshot script
│   └── generate_internship_report.py   # JSS University Internship PDF generator
├── tests/                              # Pytest unit & integration suite (9/9 passing)
├── reports/                            # Sample PDF, CSV, and JSON investigation reports
├── docs/
│   └── SafeX_Internship_Project_Report.pdf
└── assets/screenshots/                 # Genuine UI screenshots
```

---

## 💻 Installation & Execution (macOS Apple Silicon / Linux)

### 1. Clone the repository
```bash
git clone https://github.com/Sudarshan28/SafeX.git
cd SafeX
```

### 2. Create & activate virtual environment
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Run the live demonstration script (populates sample events & reports)
```bash
python scripts/demo_tamper.py
```

### 5. Launch the Streamlit Dashboard
```bash
python main.py
# Or directly:
streamlit run app.py
```
Open **http://localhost:8501** in your browser.

### 6. Run Automated Tests
```bash
pytest -v
```

---

## ☁️ Deploying on Render

SafeX includes a ready-to-use [`render.yaml`](render.yaml) Blueprint:

1. Push your repository to GitHub (`main` branch).
2. In the [Render Dashboard](https://dashboard.render.com/), click **New + → Blueprint** (or **New + → Web Service**) and connect `Sudarshan28/SafeX`.
3. If creating a Web Service manually, use:
   - **Runtime:** `Python 3`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `streamlit run app.py --server.port $PORT --server.address 0.0.0.0 --server.headless true`
4. On cold start, SafeX automatically creates a SHA-256 baseline and seeds initial sample telemetry, and you can trigger live simulations anytime from **Live Monitoring → Simulate Tamper Attack**.

---

## 🧪 Automated Test Results

All 9 automated unit and integration tests pass on Apple Silicon (`macOS`, `Python 3.14.2`):

```text
tests/test_audit_analyzer.py::test_detects_sensitive_hash_tampering PASSED
tests/test_audit_analyzer.py::test_detects_extension_altering_rename PASSED
tests/test_database.py::test_insert_and_query_events PASSED
tests/test_database.py::test_monitored_paths_and_alerts PASSED
tests/test_file_monitor.py::test_watchdog_captures_create_modify_rename_delete PASSED
tests/test_integrity_checker.py::test_compute_sha256_and_baseline_verification PASSED
tests/test_process_tracker.py::test_unknown_attribution_when_no_open_handle PASSED
tests/test_process_tracker.py::test_open_handle_attribution_when_process_holds_file PASSED
tests/test_report_generator.py::test_generate_all_report_formats PASSED
============================== 9 passed in 4.34s ===============================
```

---

## 📄 Deliverables Included
- **Complete Source Code & Modular Architecture** (`core/`, `forensic/`, `ui/`, `config/`)
- **Internship Project Report (PDF):** [`docs/SafeX_Internship_Project_Report.pdf`](docs/SafeX_Internship_Project_Report.pdf)
- **Sample Investigation Reports:** [`reports/`](reports/) (`PDF`, `CSV`, `JSON`)
- **Automated Test Suite:** [`tests/`](tests/)
- **Live Tampering Demo Script:** [`scripts/demo_tamper.py`](scripts/demo_tamper.py)
