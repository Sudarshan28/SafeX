# 🔐 SafeX — Digital File Access & Tampering Attribution System

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Cybersecurity-Digital%20Forensics-red?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Domain-Ethical%20Hacking-black?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Project-Under%20Development-orange?style=for-the-badge" />
</p>

<p align="center">
  <b>Monitor. Investigate. Attribute. Secure.</b>
</p>

<p align="center">
  A Python-based digital forensics tool designed to monitor file activity, detect unauthorised modifications, and investigate user and process activity through system audit records.
</p>

---

## 📌 Overview

**SafeX** is a cybersecurity and digital forensics project focused on identifying suspicious file activities and supporting investigations into unauthorised access, modification, renaming, and deletion of sensitive files.

Traditional file integrity monitoring systems can identify whether a file has changed, but determining which operating-system account or process performed the action requires additional monitoring and audit information.

SafeX aims to bridge this gap by combining filesystem monitoring, cryptographic hashing, process information, and system audit records into a unified investigation workflow.

## 📊 Project Information

| Attribute | Details |
|---|---|
| Project Name | SafeX |
| Project Category | Cybersecurity & Digital Forensics |
| Primary Language | Python |
| Project Type | Security Monitoring & Investigation |
| Core Focus | File Activity Attribution |
| Hashing Algorithm | SHA-256 |
| Monitoring | Filesystem & OS Audit Events |
| Development Status | Under Development |
| Intended Environment | Windows / Linux (platform-dependent) |

## 🕵️ Investigation Capabilities

SafeX is designed to support investigations into:

- Unauthorised file modifications
- Suspicious file access activity
- File deletion and renaming
- User-account-associated activities
- Process-related file operations
- Digital evidence integrity verification

## 📋 Sample Investigation Scenario

**Scenario:** A confidential company document has been modified without authorisation.

The investigation aims to collect:

| Investigation Field | Example |
|---|---|
| File Name | confidential_report.txt |
| Event Type | File Modified |
| Associated User | test_user |
| Process Name | text_editor |
| Process ID | 2451 |
| Event Timestamp | Recorded event time |
| Original SHA-256 | Baseline fingerprint |
| Current SHA-256 | Updated fingerprint |
| Investigation Status | Modification Detected |

*Note: Example data only. Actual attribution fields depend on the operating-system audit events collected.*

## 🧪 Testing & Validation

Planned validation scenarios:

- [ ] Detect file modifications.
- [ ] Identify deleted files.
- [ ] Detect file renaming.
- [ ] Record newly created files.
- [ ] Verify SHA-256 hash differences.
- [ ] Collect available user-account information.
- [ ] Correlate file events with process information.
- [ ] Generate an investigation report.

## 🗺️ Development Roadmap

- [x] GitHub repository initialization.
- [x] Project concept and documentation.
- [ ] Core filesystem monitoring.
- [ ] SHA-256 integrity verification.
- [ ] Operating-system audit integration.
- [ ] User and process event correlation.
- [ ] Investigation report generation.
- [ ] End-to-end testing.
- [ ] Demonstration screenshots.

## 📚 References & Learning Areas

- Python Documentation
- Digital Forensics Fundamentals
- Operating System Auditing
- Cryptographic Hashing
- Filesystem Monitoring
- Cybersecurity Incident Response
## 🚨 Problem Statement

In modern computing environments, unauthorised access and modification of confidential files pose significant security risks.

Organisations often face challenges such as:

- Identifying which user account accessed or modified a file.
- Detecting unauthorised file modifications and deletions.
- Tracking suspicious file operations.
- Maintaining reliable records of security-related activities.
- Investigating incidents using timestamps and system-generated evidence.

**SafeX focuses on providing visibility into these activities and supporting digital investigations.**

## 🎯 Project Objectives

- Monitor selected directories for filesystem activity.
- Detect unauthorised modifications, deletions, and file creation.
- Generate SHA-256 fingerprints for file integrity verification.
- Capture available user-account and process information.
- Maintain timestamped activity logs.
- Correlate filesystem events with available operating-system audit records.
- Generate structured digital investigation reports.

## ⚡ Key Features

| Feature | Description |
|---|---|
| 🔍 File Activity Monitoring | Monitors file creation, modification, deletion and renaming. |
| 👤 User Attribution | Records associated operating-system user information where available. |
| ⚙️ Process Tracking | Captures process names and PIDs where supported. |
| 🔐 SHA-256 Verification | Detects changes through cryptographic hash comparison. |
| 🕒 Activity Timeline | Maintains timestamped records of monitored events. |
| 🚨 Tampering Detection | Identifies changes against previously recorded file baselines. |
| 📁 Evidence Logging | Stores investigation records in structured formats. |
| 📊 Investigation Reports | Summarises detected activities for further analysis. |

## 🏗️ System Architecture

```text
             SAFE X SYSTEM
                   |
                   v
        +----------------------+
        |  Filesystem Monitor  |
        +----------------------+
                   |
                   v
        +----------------------+
        |   Event Collection   |
        +----------------------+
                   |
          +--------+--------+
          |                 |
          v                 v
   +-------------+   +-------------+
   | User &      |   | SHA-256     |
   | Process     |   | Integrity   |
   | Information |   | Verification|
   +-------------+   +-------------+
          |                 |
          +--------+--------+
                   |
                   v
        +----------------------+
        | Event Correlation    |
        | & Investigation      |
        +----------------------+
                   |
                   v
        +----------------------+
        | Evidence & Audit Logs|
        +----------------------+
                   |
                   v
        +----------------------+
        | Investigation Report |
        +----------------------+
```

## 🔬 How SafeX Works

**Step 1 — Directory Monitoring**

The system observes selected directories and collects filesystem activity.

**Step 2 — Event Detection**

File creation, modification, deletion, and renaming events are identified.

**Step 3 — User & Process Information**

Available operating-system information is collected to help associate activities with user accounts and processes.

**Step 4 — File Integrity Verification**

SHA-256 hashes are generated and compared against previously recorded fingerprints.

**Step 5 — Evidence Collection**

Relevant events, timestamps, file information, and available process details are recorded.

**Step 6 — Investigation & Reporting**

Collected information is organised into an activity timeline and investigation report.

## 🛠️ Technology Stack

| Technology | Application |
|---|---|
| Python 3 | Core development |
| Watchdog | Filesystem event monitoring |
| Hashlib | Cryptographic hashing |
| Psutil | Process information |
| Pathlib | File and directory handling |
| SQLite | Structured event storage |
| JSON | Evidence and event records |
| OS Audit Logs | User and system activity investigation |

## 📂 Planned Project Structure

```text
SafeX/
│
├── main.py
├── README.md
├── requirements.txt
│
├── core/
│   ├── file_monitor.py
│   ├── integrity_checker.py
│   ├── process_tracker.py
│   └── event_collector.py
│
├── forensic/
│   ├── hash_analyzer.py
│   ├── audit_analyzer.py
│   └── investigation.py
│
├── database/
│   └── events.db
│
├── logs/
│   └── security_events.json
│
└── reports/
    └── investigation_report.json
```

## 💻 Installation & Setup

**1. Clone the repository**

```bash
git clone https://github.com/Sudarshan28/SafeX.git
```

**2. Navigate to the project**

```bash
cd SafeX
```

**3. Create a virtual environment**

```bash
python -m venv venv
```

**4. Activate the environment**

macOS / Linux:

```bash
source venv/bin/activate
```

Windows:

```bash
venv\Scripts\activate
```

**5. Install dependencies**

```bash
pip install -r requirements.txt
```

**6. Run the application**

```bash
python main.py
```

*Note: These instructions describe the intended setup. Commands and dependencies will be finalised as the implementation develops.*

## 🧪 Practical Use Cases

- Investigating suspicious modifications to confidential documents.
- Monitoring sensitive directories in organisational environments.
- Analysing file integrity during security investigations.
- Reviewing user-associated file activity.
- Supporting incident response and digital forensic analysis.
- Maintaining records of filesystem changes.

## 🔮 Future Enhancements

- Windows Security Event Log integration.
- Linux Audit Framework integration.
- Advanced process-to-file event correlation.
- Real-time suspicious activity notifications.
- Tamper-resistant evidence storage.
- Automated PDF investigation reports.
- Centralised security monitoring integration.
- Advanced incident timeline visualisation.

## 🔐 Security & Limitations

- User attribution depends on available operating-system audit information.
- Filesystem monitoring alone cannot reliably identify the human responsible for an action.
- Process attribution requires appropriate operating-system telemetry.
- Administrative privileges may be required for certain audit operations.
- Evidence logs should be protected against unauthorised modification.
- SafeX is an educational cybersecurity prototype, not a replacement for enterprise endpoint detection or professional digital forensic platforms.

## 👨‍💻 Author

**Sudarshan Gupta**

B.Tech CSE (AI/ML) | JSS University, Noida

**Areas of Interest:**
- Cybersecurity & Ethical Hacking
- Digital Forensics
- Python Development
- System Security & Monitoring

🔗 GitHub: https://github.com/Sudarshan28

🔗 LinkedIn: https://www.linkedin.com/in/sudarshan-gupta-601b2b324

---

<p align="center">
  <b>🔐 SafeX — Making Digital Activity More Transparent and Traceable.</b>
</p>

<p align="center">
  <i>Developed for educational and authorised cybersecurity research purposes.</i>
</p>
