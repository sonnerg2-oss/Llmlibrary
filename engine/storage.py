"""Deterministic SQLite catalog storage for the program-independent sidecar."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from typing import Any, Dict, List, Optional


class LibraryStore:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS books (
                    record_key TEXT PRIMARY KEY,
                    isbn13 TEXT,
                    isbn10 TEXT,
                    barcode_raw TEXT,
                    title TEXT,
                    authors_json TEXT,
                    publisher TEXT,
                    publish_year TEXT,
                    language TEXT,
                    description TEXT,
                    subjects_json TEXT,
                    dewey_code TEXT,
                    dewey_label TEXT,
                    category TEXT,
                    summary_json TEXT,
                    keywords_json TEXT,
                    missing_signals_json TEXT,
                    cover_jpg_path TEXT,
                    cover_jpg_url TEXT,
                    ai_source TEXT,
                    created_at REAL,
                    updated_at REAL
                )
                """
            )
            conn.commit()

    def _row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "record_key": row["record_key"],
            "isbn13": row["isbn13"],
            "isbn10": row["isbn10"],
            "barcode_raw": row["barcode_raw"],
            "title": row["title"],
            "authors": json.loads(row["authors_json"] or "[]"),
            "publisher": row["publisher"],
            "publish_year": row["publish_year"],
            "language": row["language"],
            "description": row["description"],
            "subjects": json.loads(row["subjects_json"] or "[]"),
            "dewey_code": row["dewey_code"],
            "dewey_label": row["dewey_label"],
            "category": row["category"],
            "summary": json.loads(row["summary_json"] or "[]"),
            "keywords": json.loads(row["keywords_json"] or "[]"),
            "missing_signals": json.loads(row["missing_signals_json"] or "[]"),
            "cover_jpg_path": row["cover_jpg_path"],
            "cover_jpg_url": row["cover_jpg_url"],
            "ai_source": row["ai_source"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def upsert_book(self, record: Dict[str, Any]) -> Dict[str, Any]:
        now = time.time()
        existing = self.get_book(record["record_key"])
        created_at = existing["created_at"] if existing else now

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO books (
                    record_key, isbn13, isbn10, barcode_raw, title, authors_json,
                    publisher, publish_year, language, description, subjects_json,
                    dewey_code, dewey_label, category, summary_json, keywords_json,
                    missing_signals_json, cover_jpg_path, cover_jpg_url, ai_source,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(record_key) DO UPDATE SET
                    isbn13=excluded.isbn13,
                    isbn10=excluded.isbn10,
                    barcode_raw=excluded.barcode_raw,
                    title=excluded.title,
                    authors_json=excluded.authors_json,
                    publisher=excluded.publisher,
                    publish_year=excluded.publish_year,
                    language=excluded.language,
                    description=excluded.description,
                    subjects_json=excluded.subjects_json,
                    dewey_code=excluded.dewey_code,
                    dewey_label=excluded.dewey_label,
                    category=excluded.category,
                    summary_json=excluded.summary_json,
                    keywords_json=excluded.keywords_json,
                    missing_signals_json=excluded.missing_signals_json,
                    cover_jpg_path=COALESCE(NULLIF(excluded.cover_jpg_path, ''), books.cover_jpg_path),
                    cover_jpg_url=COALESCE(NULLIF(excluded.cover_jpg_url, ''), books.cover_jpg_url),
                    ai_source=excluded.ai_source,
                    updated_at=excluded.updated_at
                """,
                (
                    record["record_key"],
                    record.get("isbn13"),
                    record.get("isbn10"),
                    record.get("barcode_raw") or "",
                    record.get("title") or "",
                    json.dumps(record.get("authors") or [], ensure_ascii=False),
                    record.get("publisher") or "",
                    record.get("publish_year") or "",
                    record.get("language") or "",
                    record.get("description") or "",
                    json.dumps(record.get("subjects") or [], ensure_ascii=False),
                    record.get("dewey_code") or "000",
                    record.get("dewey_label") or "",
                    record.get("category") or "UNKNOWN",
                    json.dumps(record.get("summary") or [], ensure_ascii=False),
                    json.dumps(record.get("keywords") or [], ensure_ascii=False),
                    json.dumps(record.get("missing_signals") or [], ensure_ascii=False),
                    record.get("cover_jpg_path") or "",
                    record.get("cover_jpg_url") or "",
                    record.get("ai_source") or "",
                    created_at,
                    now,
                ),
            )
            conn.commit()
        return self.get_book(record["record_key"]) or record

    def get_book(self, record_key: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM books WHERE record_key = ? OR isbn13 = ? OR isbn10 = ?",
                (record_key, record_key, record_key),
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def update_cover(self, record_key: str, cover_path: str, cover_url: str) -> Optional[Dict[str, Any]]:
        book = self.get_book(record_key)
        if not book:
            return None
        missing = [s for s in book.get("missing_signals", []) if s != "COVER_JPG"]
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE books
                SET cover_jpg_path = ?, cover_jpg_url = ?, missing_signals_json = ?, updated_at = ?
                WHERE record_key = ?
                """,
                (cover_path, cover_url, json.dumps(missing, ensure_ascii=False), time.time(), book["record_key"]),
            )
            conn.commit()
        return self.get_book(book["record_key"])

    def list_books(self, query: str = "", limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if query.strip():
                like = f"%{query.strip()}%"
                rows = conn.execute(
                    """
                    SELECT * FROM books
                    WHERE title LIKE ? OR isbn13 LIKE ? OR authors_json LIKE ? OR keywords_json LIKE ? OR dewey_code LIKE ?
                    ORDER BY updated_at DESC LIMIT ?
                    """,
                    (like, like, like, like, like, limit),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM books ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
        return [self._row_to_dict(r) for r in rows]
