"""Browser security headers shared by the services.

A Content-Security-Policy without `default-src` only restricts what it names, so these policies stop
clickjacking and stray frames without breaking the pages' own inline scripts.
"""
from __future__ import annotations

from fastapi import FastAPI, Request

# Swagger UI (/docs) loads its script from a CDN, so it is left without a policy.
_NO_POLICY = ("/docs", "/redoc", "/openapi.json")


def add_security_headers(app: FastAPI, csp: str, frame_options: str | None = "DENY") -> None:
    @app.middleware("http")
    async def _headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if frame_options:
            response.headers.setdefault("X-Frame-Options", frame_options)
        if not request.url.path.startswith(_NO_POLICY):
            response.headers.setdefault("Content-Security-Policy", csp)
        return response
