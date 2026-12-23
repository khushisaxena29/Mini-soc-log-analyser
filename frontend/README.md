# Mini SOC dashboard (React + Vite)

## Backend change (CORS)
Add to `api/main.py`, directly after `app = FastAPI(...)`:
```python
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["GET"], allow_headers=["*"])
```

## Run
Backend, from the project root (the database path is relative):
```bash
python -m venv .venv && source .venv/bin/activate
pip install fastapi uvicorn
python -m storage.database
uvicorn api.main:app --reload --port 8000
```
Frontend (Node 18, 20 or 22+), in a second terminal:
```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```
Open http://localhost:5173

## Limits of the current API
- No `CRITICAL` severity exists.
- No count/stats endpoint: totals and charts cover at most 1000 records.
- No endpoint for `wazuh_auth_events`: the auth failure card counts endpoint events only.
