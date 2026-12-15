from __future__ import annotations
import json
import sqlite3
from pathlib import Path
from typing import Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS programs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    config_path TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id),
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMP,
    status TEXT DEFAULT 'running',
    config_hash TEXT
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id),
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    parent TEXT,
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    meta_json TEXT DEFAULT '{}',
    UNIQUE(program_id, type, value)
);
CREATE INDEX IF NOT EXISTS idx_assets_program_type ON assets(program_id, type);
CREATE INDEX IF NOT EXISTS idx_assets_value ON assets(value);

CREATE TABLE IF NOT EXISTS run_assets (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    PRIMARY KEY (run_id, asset_id)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL REFERENCES programs(id),
    asset_id INTEGER REFERENCES assets(id),
    template_id TEXT,
    severity TEXT,
    name TEXT,
    evidence TEXT,
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(program_id, template_id, name, asset_id)
);

CREATE TABLE IF NOT EXISTS tags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    rule_id TEXT,
    category TEXT,
    confidence TEXT,
    weight INTEGER,
    matched_text TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tags_asset ON tags(asset_id);
CREATE INDEX IF NOT EXISTS idx_tags_category ON tags(category);

CREATE TABLE IF NOT EXISTS vuln_hints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    hint TEXT,
    source_category TEXT,
    score INTEGER,
    UNIQUE(asset_id, hint, source_category)
);

CREATE TABLE IF NOT EXISTS triage (
    asset_id INTEGER PRIMARY KEY REFERENCES assets(id),
    score INTEGER,
    priority_bucket TEXT,
    top_categories TEXT,
    top_hints TEXT,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS js_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER REFERENCES assets(id),
    url TEXT,
    size_bytes INTEGER,
    beautified BOOLEAN DEFAULT 0,
    source_map_url TEXT,
    source_map_fetched BOOLEAN DEFAULT 0,
    analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS js_secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    js_file_id INTEGER REFERENCES js_files(id),
    asset_id INTEGER REFERENCES assets(id),
    rule_id TEXT,
    category TEXT,
    matched_value TEXT,
    context TEXT,
    line_number INTEGER,
    entropy REAL,
    verified TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS js_endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    js_file_id INTEGER REFERENCES js_files(id),
    asset_id INTEGER REFERENCES assets(id),
    endpoint TEXT,
    method TEXT,
    is_absolute BOOLEAN DEFAULT 0
);

CREATE TABLE IF NOT EXISTS stage_state (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    stage TEXT NOT NULL,
    status TEXT DEFAULT 'pending',
    started_at TIMESTAMP,
    finished_at TIMESTAMP,
    error TEXT,
    produced INTEGER DEFAULT 0,
    PRIMARY KEY (run_id, stage)
);
"""


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # ─── Programs & runs ─────────────────────────────────────────────
    def get_or_create_program(self, name: str, config_path: Optional[str] = None) -> int:
        cur = self.conn.execute("SELECT id FROM programs WHERE name = ?", (name,))
        row = cur.fetchone()
        if row:
            if config_path:
                self.conn.execute("UPDATE programs SET config_path=? WHERE id=?", (config_path, row["id"]))
                self.conn.commit()
            return row["id"]
        cur = self.conn.execute("INSERT INTO programs (name, config_path) VALUES (?, ?)", (name, config_path))
        self.conn.commit()
        return cur.lastrowid

    def create_run(self, program_id: int, config_hash: str) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO runs (program_id, config_hash, status) VALUES (?, ?, 'running')",
                (program_id, config_hash),
            )
            run_id = cur.lastrowid
            self.conn.execute(
                "INSERT INTO run_assets (run_id, asset_id) "
                "SELECT ?, id FROM assets WHERE program_id=?",
                (run_id, program_id),
            )
        return run_id

    def finish_run(self, run_id: int, status: str = "completed") -> None:
        self.conn.execute(
            "UPDATE runs SET finished_at=CURRENT_TIMESTAMP, status=? WHERE id=?",
            (status, run_id),
        )
        self.conn.commit()

    # ─── Assets ──────────────────────────────────────────────────────
    def upsert_asset(self, program_id: int, type: str, value: str,
                     parent: Optional[str] = None,
                     meta: Optional[dict] = None) -> tuple[int, bool]:
        cur = self.conn.execute(
            "SELECT id FROM assets WHERE program_id=? AND type=? AND value=?",
            (program_id, type, value),
        )
        row = cur.fetchone()
        if row:
            self.conn.execute(
                "UPDATE assets SET last_seen=CURRENT_TIMESTAMP, "
                "parent=COALESCE(?, parent), "
                "meta_json=COALESCE(?, meta_json) WHERE id=?",
                (parent, json.dumps(meta) if meta else None, row["id"]),
            )
            self.conn.commit()
            return row["id"], False
        cur = self.conn.execute(
            "INSERT INTO assets (program_id, type, value, parent, meta_json) VALUES (?, ?, ?, ?, ?)",
            (program_id, type, value, parent, json.dumps(meta) if meta else "{}"),
        )
        self.conn.commit()
        return cur.lastrowid, True

    def link_run_asset(self, run_id: int, asset_id: int) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO run_assets (run_id, asset_id) VALUES (?, ?)",
            (run_id, asset_id),
        )
        self.conn.commit()

    def assets_for_run(self, run_id: int) -> list[sqlite3.Row]:
        cur = self.conn.execute(
            "SELECT a.* FROM assets a JOIN run_assets ra ON ra.asset_id = a.id WHERE ra.run_id=?",
            (run_id,),
        )
        return cur.fetchall()

    def list_assets(self, program_id: int, type: Optional[str] = None) -> list[sqlite3.Row]:
        if type:
            cur = self.conn.execute(
                "SELECT * FROM assets WHERE program_id=? AND type=? ORDER BY value",
                (program_id, type),
            )
        else:
            cur = self.conn.execute(
                "SELECT * FROM assets WHERE program_id=? ORDER BY type, value",
                (program_id,),
            )
        return cur.fetchall()

    # ─── Tags & hints ────────────────────────────────────────────────
    def add_tag(self, asset_id: int, rule_id: str, category: str,
                confidence: str, weight: int, matched_text: str) -> None:
        self.conn.execute(
            "INSERT INTO tags (asset_id, rule_id, category, confidence, weight, matched_text) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (asset_id, rule_id, category, confidence, weight, matched_text),
        )
        self.conn.commit()

    def add_vuln_hint(self, asset_id: int, hint: str, source_category: str, score: int) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO vuln_hints (asset_id, hint, source_category, score) "
            "VALUES (?, ?, ?, ?)",
            (asset_id, hint, source_category, score),
        )
        self.conn.commit()

    def clear_tags(self, asset_id: int) -> None:
        self.conn.execute("DELETE FROM tags WHERE asset_id=?", (asset_id,))
        self.conn.execute("DELETE FROM vuln_hints WHERE asset_id=?", (asset_id,))
        self.conn.commit()

    def tags_for_asset(self, asset_id: int) -> list[sqlite3.Row]:
        cur = self.conn.execute("SELECT * FROM tags WHERE asset_id=? ORDER BY weight DESC", (asset_id,))
        return cur.fetchall()

    def hints_for_asset(self, asset_id: int) -> list[sqlite3.Row]:
        cur = self.conn.execute("SELECT * FROM vuln_hints WHERE asset_id=? ORDER BY score DESC", (asset_id,))
        return cur.fetchall()

    # ─── Stage state ─────────────────────────────────────────────────
    def record_stage_state(self, run_id: int, stage: str, status: str,
                           produced: int = 0, error: Optional[str] = None) -> None:
        self.conn.execute(
            "INSERT INTO stage_state (run_id, stage, status, started_at, finished_at, error, produced) "
            "VALUES (?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?, ?) "
            "ON CONFLICT(run_id, stage) DO UPDATE SET "
            "status=excluded.status, finished_at=CURRENT_TIMESTAMP, "
            "error=excluded.error, produced=excluded.produced",
            (run_id, stage, status, error, produced),
        )
        self.conn.commit()
