"""Persistent SQLite storage for TR-31 wrapped key blocks."""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Tuple

from app.tr31 import TR31Header


class KeyBlockStore:
    """Stores KEK-wrapped TR-31 key blocks in SQLite so key rotations survive restarts."""

    def __init__(self, db_path: str = ":memory:") -> None:
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tr31_key_blocks (
                    key_id TEXT PRIMARY KEY,
                    key_usage TEXT NOT NULL,
                    algorithm TEXT NOT NULL,
                    mode_of_use TEXT NOT NULL,
                    key_version TEXT NOT NULL,
                    tr31_block TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 0,
                    created_at_utc TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def save_block(self, key_id: str, header: TR31Header, tr31_block: str, is_active: bool = False) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            if is_active:
                self._conn.execute(
                    "UPDATE tr31_key_blocks SET is_active = 0 WHERE key_usage = ?",
                    (header.key_usage,),
                )
            self._conn.execute(
                """
                INSERT INTO tr31_key_blocks (
                    key_id, key_usage, algorithm, mode_of_use, key_version, tr31_block, is_active, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(key_id) DO UPDATE SET
                    key_usage = excluded.key_usage,
                    algorithm = excluded.algorithm,
                    mode_of_use = excluded.mode_of_use,
                    key_version = excluded.key_version,
                    tr31_block = excluded.tr31_block,
                    is_active = excluded.is_active
                """,
                (
                    key_id,
                    header.key_usage,
                    header.algorithm,
                    header.mode_of_use,
                    header.key_version,
                    tr31_block,
                    1 if is_active else 0,
                    now,
                ),
            )
            self._conn.commit()

    def load_all(self) -> Tuple[Dict[str, str], Dict[str, str]]:
        """Return (key_id -> tr31_block, key_usage -> active_key_id)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT key_id, key_usage, tr31_block, is_active FROM tr31_key_blocks ORDER BY created_at_utc ASC"
            ).fetchall()
        blocks: Dict[str, str] = {}
        active_by_usage: Dict[str, str] = {}
        for key_id, key_usage, tr31_block, is_active in rows:
            blocks[key_id] = tr31_block
            if is_active:
                active_by_usage[key_usage] = key_id
        return blocks, active_by_usage
