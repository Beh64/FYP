"""Routes that exist only for the demo answer 404 when SPG_DEMO_MODE=0."""
from fastapi import Depends

from common import config
from common.errors import fail


def demo_only() -> None:
    if not config.DEMO_MODE:
        fail(404, "not_found", "Not found")


DEMO = {"dependencies": [Depends(demo_only)], "include_in_schema": config.DEMO_MODE}
