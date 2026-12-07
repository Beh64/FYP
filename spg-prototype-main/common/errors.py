"""One error shape for every service route (tech doc 6.13):

    { "error": { "code": "signature_invalid", "message": "...", "request_id": "req_..." } }
"""
from __future__ import annotations

from fastapi import HTTPException


class ApiError(HTTPException):
    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(status_code=status_code, detail={"code": code, "message": message})


def fail(status_code: int, code: str, message: str):
    raise ApiError(status_code, code, message)
