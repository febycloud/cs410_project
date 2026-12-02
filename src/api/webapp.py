"""Serve the built frontend and existing API from one origin."""

from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from .main import app as api

frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"

app = FastAPI(openapi_url=None)
# Register the API first so the static root does not catch API requests.
app.mount("/api", api)
app.mount("/", StaticFiles(directory=frontend_dist, html=True))
