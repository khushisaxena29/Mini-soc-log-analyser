import sqlite3
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from storage.database import (
    DATABASE_PATH,
    get_alerts,
    get_endpoint_events,
)


app = FastAPI(
    title="Mini SOC Log Analyser API",
    description="REST API for security alerts and Linux endpoint events.",
    version="1.0.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_methods=["GET"],
    allow_headers=["*"],
)

@app.get("/")
def root():
    return {
        "message": "Mini SOC Log Analyser API",
        "version": "1.0.0",
        "docs": "/docs",
    }


@app.get("/health")
def health_check():
    db_path = Path(DATABASE_PATH)

    if not db_path.is_file():
        return JSONResponse(
            status_code=503,
            content={
                "status": "degraded",
                "database": "not_found",
            },
        )

    try:
        connection = sqlite3.connect(
            f"file:{db_path.resolve()}?mode=ro",
            uri=True,
            timeout=5,
        )

        try:
            connection.execute("SELECT 1")
        finally:
            connection.close()

    except sqlite3.Error:
        return JSONResponse(
            status_code=503,
            content={
                "status": "degraded",
                "database": "unavailable",
            },
        )

    return {
        "status": "healthy",
        "database": "connected",
    }


@app.get("/api/alerts")
def read_alerts(
    limit: int = Query(default=100, ge=1, le=1000),
    severity: str | None = None,
):
    try:
        alerts = get_alerts(
            limit=limit,
            severity=severity,
            db_path=DATABASE_PATH,
        )

        return {
            "count": len(alerts),
            "alerts": alerts,
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    except sqlite3.Error:
        raise HTTPException(
            status_code=500,
            detail="Database error while retrieving alerts.",
        )


@app.get("/api/endpoint-events")
def read_endpoint_events(
    limit: int = Query(default=100, ge=1, le=1000),
    event_type: str | None = None,
    since_epoch: float | None = None,
):
    try:
        events = get_endpoint_events(
            limit=limit,
            event_type=event_type,
            db_path=DATABASE_PATH,
            since_epoch=since_epoch,
        )

        return {
            "count": len(events),
            "events": events,
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    except sqlite3.Error:
        raise HTTPException(
            status_code=500,
            detail="Database error while retrieving endpoint events.",
        )
