# Mini SOC Log Analyser

A Python-based Security Operations Center (SOC) project that analyses authentication logs, processes Wazuh security findings, monitors Linux endpoint events, detects suspicious activity, and stores alerts using SQLite.

## Features

- Authentication log parsing and validation.
- Brute-force and suspicious login detection.
- Wazuh finding normalization, ingestion, and correlation.
- Linux sudo authentication monitoring.
- SQLite event and alert storage.
- FastAPI backend.
- React and Vite dashboard.
- Automated backend tests.

## Technology Stack

- Python, FastAPI, SQLite, Uvicorn
- React, JavaScript, Vite, Tailwind CSS
- Axios, Recharts, Pytest
- Wazuh integration and Linux systemd journal

## Project Structure

- `api/` – FastAPI backend
- `detection_engine/` – Log parsing and detection rules
- `endpoint_monitoring/` – Linux endpoint monitoring
- `frontend/` – React dashboard
- `storage/` – SQLite database
- `tests/` – Automated tests
- `wazuh_integration/` – Wazuh processing
- `main_v2.py` – CLI entry point

## Installation

Clone the repository:

```bash
git clone https://github.com/khushisaxena29/Mini-soc-log-analyser.git
cd Mini-soc-log-analyser
```

Create a Python environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Initialize the database:

```bash
python -m storage.database
```

Install frontend dependencies:

```bash
cd frontend
npm ci
cp .env.example .env
```

Set `VITE_API_URL=http://127.0.0.1:8000` in `frontend/.env`.

## Run the Application

Start the backend from the project root:

```bash
uvicorn api.main:app --reload --host 127.0.0.1 --port 8000
```

Start the frontend from the frontend directory in another terminal:

```bash
npm run dev
```

Open the dashboard:

http://localhost:5173

API documentation:

http://127.0.0.1:8000/docs

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | API root |
| GET | `/health` | Health check |
| GET | `/api/alerts` | Retrieve alerts |
| GET | `/api/endpoint-events` | Retrieve endpoint events |

## CLI Usage

```bash
python main_v2.py --input sample_logs.txt
```

## Run Tests

From the project root:

```bash
python -m pytest -v
```

## Endpoint Detection Thresholds

Sudo authentication failures are evaluated within a 60-second window:

- 1–2 failures: No alert
- 3–4 failures: MEDIUM
- 5 or more failures: HIGH

## Limitations

- No live Wazuh server connection or continuous event streaming.
- Endpoint monitoring requires Linux systemd journal support and suitable permissions.
- Endpoint collection is not currently exposed as a dashboard action or API endpoint.
- API endpoints are read-only.
- Authentication and role-based access control are not implemented.
- No dedicated frontend automated test suite.

## Dashboard Screenshots

### Overview
![Overview Dashboard](screenshots/overview-1.png)
![Overview Dashboard - Scrolled](screenshots/overview-2.png)

### Alerts
![Alerts Dashboard](screenshots/alerts-1.png)
![Alerts Dashboard - Scrolled](screenshots/alerts-2.png)

### Endpoint Monitoring
![Endpoint Monitoring](screenshots/endpoint-monitoring-1.png)
![Endpoint Monitoring](screenshots/endpoint-monitoring-2.png)
![Endpoint Monitoring](screenshots/endpoint-monitoring-3.png)
![Endpoint Monitoring](screenshots/endpoint-monitoring-4.png)

### Events
![Events Dashboard](screenshots/events-1.png)
![Events Dashboard](screenshots/events-2.png)
![Events Dashboard](screenshots/events-3.png)

### Analytics
![Analytics Dashboard](screenshots/analytics-1.png)
![Analytics Dashboard](screenshots/analytics-2.png)

### System Health
![System Health Dashboard](screenshots/system-health-1.png)

### Settings
![Dashboard Settings](screenshots/settings-1.png)

---

**Author:** Khushi Saxena
**Project:** Mini SOC Log Analyser
