# Mini SOC Log Analyser

A Python-based cybersecurity learning project that analyses login authentication logs and identifies suspicious login activity using rule-based detection.

## Project Overview

The Mini SOC Log Analyser simulates a basic Security Operations Center (SOC) investigation workflow.

It processes login records, identifies repeated failed login attempts, assigns severity levels, and detects successful logins following multiple failed attempts.

This project was developed for hands-on learning of Python programming, Linux, log analysis, and basic security monitoring.

## Features

- **Login Log Parsing:** Extracts timestamps, usernames, IP addresses, and authentication status.
- **Brute-Force Detection:** Identifies repeated failed login attempts within a 60-second window.
- **Severity Classification:** Assigns LOW, MEDIUM, or HIGH severity based on predefined thresholds.
- **Suspicious Login Detection:** Detects successful authentication after three or more failed attempts within five minutes for the same IP address and username.
- **Input Validation:** Identifies malformed log records.
- **Security Reporting:** Displays investigation results and saves a report automatically.

## Technologies Used

- Python 3
- Linux (Ubuntu / WSL)
- Python Standard Library
- Git and GitHub

## Project Structure

```text
mini-soc-log-analyser/
├── log_analyser.py
├── sample_logs.txt
├── README.md
├── .gitignore
└── docs/
    └── sample_security_report.txt
```

## Log Format

The analyser expects records in the following format:

```text
YYYY-MM-DD HH:MM:SS USER=username IP=address STATUS=FAILED
```

Example:

```text
2026-12-19 10:00:00 USER=admin IP=192.0.2.50 STATUS=FAILED
```

The included dataset contains synthetic demonstration records.

## Detection Logic

### 1. Repeated Failed Login Detection

The program calculates the maximum number of failed login attempts from each IP address within any 60-second window.

| Attempts within 60 seconds | Severity |
|---|---|
| 0–1 | LOW |
| 2–4 | MEDIUM |
| 5 or more | HIGH |

### 2. Successful Login After Repeated Failures

The program generates a suspicious-login alert when:

- The same IP address targets the same username.
- At least three failed login attempts occur.
- A successful login follows those failures within five minutes.

This is a detection signal and does not independently prove account compromise.

## Installation and Usage

### Requirements

- Python 3.8 or later
- Linux, macOS, or Windows with Python installed

No third-party Python packages are required.

### Clone the Repository

```bash
git clone https://github.com/khushisaxena29/mini-soc-log-analyser.git
cd mini-soc-log-analyser
```

### Run the Analyser

```bash
python3 log_analyser.py
```

The default input file is `sample_logs.txt`.

### Analyse Another Log File

```bash
python3 log_analyser.py another_logs.txt
```

### Specify a Custom Report Location

```bash
python3 log_analyser.py sample_logs.txt --output reports/custom_report.txt
```

## Sample Results

The included dataset demonstrates:

- MEDIUM severity for repeated failed login attempts.
- HIGH severity for five failed attempts within 60 seconds.
- A suspicious successful login following repeated failures.
- Successful validation of all 18 sample login records.

See [`docs/sample_security_report.txt`](docs/sample_security_report.txt) for an example investigation report.

## Limitations

- Uses synthetic login records rather than live production logs.
- Detection thresholds are predefined educational rules.
- Does not perform real-time monitoring.
- Does not establish whether an account has actually been compromised.
- Does not use threat intelligence or external IP reputation services.

## Learning Outcomes

Through this project, I practised:

- Python file handling and data processing.
- Log parsing and timestamp analysis.
- Rule-based security event detection.
- Brute-force attack indicators.
- Authentication event correlation.
- Basic security reporting.
- Linux command-line operations.

## Author

**Khushi Saxena**

B.Tech CSE (AI & ML) | Python Developer | Cybersecurity Learner

- GitHub: [khushisaxena29](https://github.com/khushisaxena29)
- LinkedIn: [Khushi Saxena](https://www.linkedin.com/in/khushi-saxena-41535831a/)

---

**Disclaimer:** This project is intended for educational and defensive cybersecurity learning. All included login records are synthetic.
