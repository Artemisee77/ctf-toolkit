#!/usr/bin/env python3
"""Starter template for CTF Web challenge HTTP client scripting (stdlib urllib)."""

import json
import urllib.request
from typing import Dict, Optional, Tuple


def fetch(url: str, headers: Optional[Dict[str, str]] = None, data: Optional[bytes] = None) -> Tuple[int, Dict[str, str], str]:
    req = urllib.request.Request(url, data=data, headers=headers or {})
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, dict(resp.headers), body


def main() -> None:
    target = "http://127.0.0.1:8000/"
    print(f"Configure target URL in web_template.py (default: {target})")


if __name__ == "__main__":
    main()
