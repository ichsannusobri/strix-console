"""Benign local dummy target app for Track A guard-proxy testing (127.0.0.1:9001)."""

from __future__ import annotations

import uvicorn
from fastapi import FastAPI

app = FastAPI(title="Strix Console Dummy Target", docs_url=None, redoc_url=None)


@app.get("/")
async def index() -> dict[str, str]:
    return {"status": "ok", "service": "dummy-target"}


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "healthy"}


@app.get("/admin")
async def admin_area() -> dict[str, str]:
    return {"area": "admin", "note": "Should be blocked when /admin is in deny_paths"}


@app.get("/api/items")
async def list_items() -> dict[str, list[dict[str, object]]]:
    return {"items": [{"id": 1, "name": "Widget A"}, {"id": 2, "name": "Widget B"}]}


@app.delete("/api/items/{item_id}")
async def delete_item(item_id: int) -> dict[str, object]:
    return {"deleted": item_id, "note": "Should be blocked in non-destructive mode"}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=9001, log_level="warning")
