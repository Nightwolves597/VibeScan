"""Which of the programs listening on this computer are web apps, and what they are called."""

from __future__ import annotations

import asyncio
import html
import re
import time
from typing import Any

import httpx

TIMEOUT = 2.0
CACHE_S = 60.0
MAX_BYTES = 128 * 1024
# Databases and the like: never send them HTTP.
NOT_WEB = {22, 25, 53, 110, 143, 465, 587, 993, 995, 1433, 1521, 3306, 5432, 6379, 11211, 27017}

_cache: dict[tuple[int, int | None], tuple[float, dict[str, Any] | None]] = {}
_TITLE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")


def framework(headers: httpx.Headers, text: str) -> tuple[str | None, str | None]:
    """(id used by the website traps, name to show)."""
    powered = headers.get("x-powered-by", "").lower()
    server = headers.get("server", "").lower()
    if "next.js" in powered or "/_next/" in text:
        return "nextjs", "Next.js"
    if "/@vite/client" in text:
        return None, "Vite"
    if "express" in powered:
        return "express", "Express"
    if "php" in powered or server.startswith("php"):
        return "php", "PHP"
    if server.startswith("wsgiserver") or "csrfmiddlewaretoken" in text:
        return "django", "Django"
    if "werkzeug" in server:
        return "flask", "Flask"
    if "uvicorn" in server:
        return "fastapi", "FastAPI"
    return None, None


async def _look(port: int) -> dict[str, Any] | None:
    for origin in (
        f"http://127.0.0.1:{port}",
        f"http://[::1]:{port}",
        f"https://127.0.0.1:{port}",
    ):
        try:
            async with (
                asyncio.timeout(TIMEOUT),
                httpx.AsyncClient(verify=False, trust_env=False, timeout=TIMEOUT) as client,
                client.stream("GET", origin + "/", headers={"Host": f"localhost:{port}"}) as r,
            ):
                raw = b""
                async for chunk in r.aiter_bytes():
                    raw += chunk
                    if len(raw) >= MAX_BYTES:
                        break
                text = raw.decode("utf-8", "replace")
                match = _TITLE.search(text)
                title = " ".join(html.unescape(match.group(1)).split())[:80] if match else ""
                trap_id, name = framework(r.headers, text)
                scheme = origin.split(":", 1)[0]
                return {
                    "url": f"{scheme}://localhost:{port}",
                    "title": title or None,
                    "framework": trap_id,
                    "framework_name": name,
                }
        except (httpx.HTTPError, OSError, TimeoutError, ValueError):
            continue
    return None


async def web_app(port: int, pid: int | None) -> dict[str, Any] | None:
    """What answers HTTP on [port], or None. Remembered for a minute per program."""
    if port in NOT_WEB:
        return None
    key, now = (port, pid), time.monotonic()
    if (hit := _cache.get(key)) and now - hit[0] < (CACHE_S if hit[1] else CACHE_S / 6):
        return hit[1]
    found = await _look(port)
    if len(_cache) > 500:
        _cache.clear()
    _cache[key] = (now, found)
    return found
