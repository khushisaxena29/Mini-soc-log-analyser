# Mini SOC Log Analyser

A Python-based Security Operations Center (SOC) project that analyses authentication logs, processes Wazuh security findings, detects suspicious login activity, and stores security alerts using SQLite.

The project demonstrates a modular security monitoring workflow, including rule-based detection, Wazuh finding normalization, authentication-event correlation, brute-force detection, persistent event storage, and alert deduplication.

## Features

### 1. Log Analysis Engine

- Authentication log parsing and validation.
- Detection of repeated failed login attempts.
- Suspicious successful-login detection.
- LOW, MEDIUM, and HIGH severity classification.
- Malformed log identification.
- Security report generation.

### 2. Wazuh Integration

- Normalize incoming Wazuh findings.
- Ingest individual or multiple findings.
- Validate incoming security events.
- Detect and skip duplicate findings.
- Correlate related PAM authentication messages.
- Identify repeated authentication failures.

### 3. Persistent Brute-Force Detection

- Detect repeated failed authentication attempts within a 60-second window.
- Maintain authentication-event history using SQLite.
- Correlate events across separate ingestion batches.
- Group events by agent and source IP, or by agent and username when an IP is unavailable.
- Generate MEDIUM and HIGH brute-force alerts.
- Generate stable SHA-256-based identifiers for derived detections.

### 4. Database and Alert Management

- SQLite-based persistent storage.
- Raw security alert persistence.
- Authentication-event persistence.
- Duplicate alert prevention.
- Configurable database path.

### 5. Testing

- Unit tests for parsing and detection rules.
- Database and CLI tests.
- Wazuh normalization and ingestion tests.
- Authentication correlation tests.
- Pipeline integration tests.
- Persistent cross-batch detection tests.

## Project Architecture

```text
Day16/
│
├── detection_engine/
│   ├── __init__.py
│   ├── detection_rules.py
│   ├── log_parser.py
│   └── pipeline.py
│
├── wazuh_integration/
│   ├── __init__.py
│   ├── brute_force.py
│   ├── correlation.py
│   ├── ingest.py
│   ├── normalizer.py
│   └── pipeline.py
│
├── storage/
│   ├── __init__.py
│   └── database.py
│
├── tests/
│   ├── test_cli.py
│   ├── test_database.py
│   ├── test_detection_rules.py
│   ├── test_log_parser.py
│   ├── test_pipeline.py
│   ├── test_wazuh_brute_force.py
│   ├── test_wazuh_correlation.py
│   ├── test_wazuh_ingest.py
│   ├── test_wazuh_normalizer.py
│   ├── test_wazuh_pipeline.py
│   └── test_wazuh_state.py
│
├── data/
├── docs/
├── reports/
│
├── log_analyser.py
├── main_v2.py
├── sample_logs.txt
├── login_logs.txt
├── README.md
└── .gitignore
```

## Technologies Used

- Python 3
- SQLite
- Linux (Ubuntu on WSL)
- Wazuh finding integration
- Git and GitHub
- pytest
- Python Standard Library

## Installation

Clone the repository:

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd Day16
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install pytest
```

## Usage

### Run the Log Analyser

```bash
python main_v2.py --input sample_logs.txt
```

Specify a custom SQLite database:

```bash
python main_v2.py --input sample_logs.txt --database data/soc_alerts.db
```

View available CLI options:

```bash
python main_v2.py --help
```

### Use the Wazuh Integration Pipeline

The Wazuh integration accepts finding dictionaries through Python functions.

Example:

```python
from wazuh_integration.pipeline import run_wazuh_pipeline

findings = [
    # Add normalized-compatible Wazuh finding dictionaries here.
]

result = run_wazuh_pipeline(
    findings,
    db_path="data/soc_alerts.db"
)

print(result)
```

The pipeline returns a summary containing:

- Total findings received.
- Raw findings ingested.
- Duplicate findings skipped.
- Rejected findings.
- Correlated authentication failures.
- Brute-force detections.
- Derived alerts successfully saved.
- Validation errors.

The exact input structure must follow the requirements of `normalize_wazuh_finding()`.

**Note:** This project currently processes Wazuh findings supplied to its Python integration functions. A live Wazuh server connection, continuous event streaming, and a graphical dashboard are not included.

## Run Tests

Run the complete test suite:

```bash
python -m pytest -v
```

## Project Goals

This project was developed to explore:

- Defensive cybersecurity.
- Security log analysis.
- SOC monitoring workflows.
- Authentication-event correlation.
- Rule-based threat detection.
- SIEM finding normalization.
- Persistent security-event processing.
- Python software architecture and automated testing.

## Current Project Status

The project includes a working log-analysis engine, SQLite persistence, Wazuh finding ingestion, authentication correlation, and cross-batch brute-force detection.

The automated test suite previously completed with 77 passing tests.

---

**Author:** Khushi Saxena
**Project:** Mini SOC Log Analyser
