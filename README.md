# Mini SOC Log Analyser

A Python-based cybersecurity project that simulates a basic Security Operations Center (SOC) workflow by analysing authentication logs, detecting suspicious login activity, assigning alert severity, and storing security alerts.

The project includes two versions:
- **V1:** A basic log analyser with rule-based detection and security reporting.
- **V2:** A modular detection engine with SQLite storage, alert deduplication, a command-line interface, and automated tests.

---

## Project Overview

The Mini SOC Log Analyser processes authentication records to identify potential security threats, including repeated failed login attempts and suspicious successful logins.

V2 improves the original implementation by separating parsing, detection, processing, and database operations into independent modules.

This project was developed for hands-on learning of Python, Linux, log analysis, defensive cybersecurity, and basic SOC monitoring concepts.

## Features

### V1 — Basic Log Analysis

- Login log parsing.
- Repeated failed login detection.
- LOW, MEDIUM, and HIGH severity classification.
- Suspicious successful-login detection.
- Malformed log validation.
- Security report generation.

### V2 — Advanced Log Analysis

- **Modular Architecture:** Separate modules for parsing, detection, processing, and storage.
- **Brute-Force Detection:** Detects repeated failed login attempts within a 60-second window.
- **Suspicious Login Detection:** Correlates repeated failures with a subsequent successful login.
- **Severity Classification:** Assigns LOW, MEDIUM, or HIGH severity.
- **SQLite Database:** Persists detected security alerts.
- **Alert Deduplication:** Uses SHA-256 fingerprints to prevent duplicate alert records.
- **CLI Interface:** Supports custom input log files and database paths.
- **Input Validation:** Identifies malformed log records.
- **Automated Testing:** Includes unit and integration tests using pytest.

## Technologies Used

- Python 3
- Linux (Ubuntu on WSL)
- SQLite
- Git and GitHub
- pytest
- Python Standard Library

## Project Architecture

```text
mini-soc-log-analyser/
│
├── detection_engine/
│   ├── __init__.py
│   ├── log_parser.py
│   ├── detection_rules.py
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
│   └── test_pipeline.py
│
├── docs/
│   └── sample_security_report.txt
│
├── log_analyser.py
├── main_v2.py
├── sample_logs.txt
├── README.md
└── .gitignore
