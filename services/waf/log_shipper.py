"""Lightweight ModSecurity JSON audit log shipper -> mini-siem /waf-logs."""

from __future__ import annotations

import json
import os
import time
import urllib.request
from pathlib import Path

LOG_PATH = Path(os.getenv("WAF_AUDIT_LOG", "/var/log/modsecurity/audit.log"))
SIEM_URL = os.getenv("MINI_SIEM_WAF_URL", "http://mini-siem:8004/waf-logs")


def ship(entry: dict) -> None:
    data = json.dumps(entry).encode("utf-8")
    req = urllib.request.Request(
        SIEM_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0):
            pass
    except Exception:
        pass


def main() -> None:
    pos = 0
    while True:
        if LOG_PATH.exists():
            size = LOG_PATH.stat().st_size
            if size < pos:
                pos = 0
            if size > pos:
                with LOG_PATH.open("r", encoding="utf-8", errors="ignore") as f:
                    f.seek(pos)
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            payload = json.loads(line)
                            ship(payload)
                        except json.JSONDecodeError:
                            ship({"message": line[:300]})
                    pos = f.tell()
        time.sleep(2.0)


if __name__ == "__main__":
    main()
