"""Deterministic unit + live localhost HTTP integration tests for Library Sidecar v1."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
import unittest
import urllib.request

from engine.cover_store import decode_base64_image, is_valid_jpeg_bytes, save_cover_jpg
from engine.isbn_utils import (
    extract_isbn_from_text,
    is_valid_isbn10,
    is_valid_isbn13,
    isbn10_to_isbn13,
    isbn13_to_isbn10,
    normalize_barcode,
)
from engine.llm_cataloger import apply_catalog_post_gate
from server.app import create_server

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def make_sample_valid_jpeg_bytes() -> bytes:
    """Create a valid minimal JPEG byte sequence (> 128 bytes) starting with FF D8 FF."""
    header = bytes.fromhex(
        "ffd8ffe000104a46494600010101004800480000"
        "ffdb004300030202030202030303030403030405"
        "0805050404050a070706080c0a0c0c0b0a0b0b0d"
        "0e12100d0e110e0b0b1016101113141515150c0f"
        "171816141812141514ffc0000b08000100010101"
        "1100ffc400140001000000000000000000000000"
        "00000009ffc40014100100000000000000000000"
        "000000000000ffda0008010100003f00d2cf20ffd9"
    )
    return header


class TestBarcodeAndJpgEngine(unittest.TestCase):
    def test_isbn13_and_isbn10_validation_and_conversion(self):
        # Clean Code / classic ISBN-13: 9780132350884 -> ISBN-10: 0132350882
        self.assertTrue(is_valid_isbn13("978-0-13-235088-4"))
        self.assertTrue(is_valid_isbn10("0-13-235088-2"))
        self.assertEqual(isbn13_to_isbn10("9780132350884"), "0132350882")
        self.assertEqual(isbn10_to_isbn13("0132350882"), "9780132350884")

        # Turkish book ISBN-13 (Kürk Mantolu Madonna): 9789753638029
        info = normalize_barcode("978-975-363-802-9")
        self.assertTrue(info["valid"])
        self.assertTrue(info["is_book_isbn"])
        self.assertEqual(info["format"], "ISBN_13")
        self.assertEqual(info["isbn13"], "9789753638029")

        # Corrupted checksum must fail deterministically
        bad = normalize_barcode("9789753638020")
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["format"], "INVALID")

        # Extraction from OCR text
        self.assertEqual(
            extract_isbn_from_text("YKY Baskı ISBN: 978-975-363-802-9 Fiyat 150 TL"),
            "9789753638029",
        )

    def test_jpg_magic_bytes_and_cover_store(self):
        jpg_bytes = make_sample_valid_jpeg_bytes()
        self.assertTrue(is_valid_jpeg_bytes(jpg_bytes))

        # Non-JPG (PNG magic bytes) must be rejected
        fake_png = b"\x89PNG\r\n\x1a\n" + b"0" * 200
        self.assertFalse(is_valid_jpeg_bytes(fake_png))

        b64_ok = "data:image/jpeg;base64," + base64.b64encode(jpg_bytes).decode("ascii")
        decoded, err = decode_base64_image(b64_ok)
        self.assertIsNone(err)
        self.assertEqual(decoded, jpg_bytes)

        b64_png = "data:image/png;base64," + base64.b64encode(fake_png).decode("ascii")
        _, png_err = decode_base64_image(b64_png)
        self.assertIsNotNone(png_err)

        with tempfile.TemporaryDirectory() as tmp:
            res = save_cover_jpg(jpg_bytes, covers_dir=tmp, file_stem="9789753638029")
            self.assertTrue(res["saved"])
            self.assertEqual(res["filename"], "9789753638029.jpg")
            self.assertTrue(os.path.isfile(os.path.join(tmp, "9789753638029.jpg")))

    def test_post_gate_enforces_config_dewey_and_set_difference(self):
        with open(os.path.join(REPO_ROOT, "config", "library_config.json"), "r", encoding="utf-8") as f:
            cfg = json.load(f)

        book = {
            "isbn13": "9789753638029",
            "title": "Kürk Mantolu Madonna",
            "authors": ["Sabahattin Ali"],
            "cover_jpg_path": "data/covers/9789753638029.jpg",
        }
        # Simulate invalid/hallucinated LLM output
        hallucinated = {
            "dewey_code": "999_FAKE",
            "category": "INVALID_CAT",
            "summary": ["1", "2", "3", "4_should_be_trimmed"],
            "keywords": ["roman", "Roman", "klasik", "edebiyat", "türk", "fazla", "ekstra"],
        }
        out = apply_catalog_post_gate(book, hallucinated, cfg, ai_source="local_ollama_hybrid")
        self.assertEqual(out["dewey_code"], "000")
        self.assertEqual(out["category"], "UNKNOWN")
        self.assertEqual(len(out["summary"]), 3)
        self.assertEqual(len(out["keywords"]), 5)
        # Present signals must NOT appear in missing_signals
        for present_sig in ("ISBN", "TITLE", "AUTHOR", "COVER_JPG"):
            self.assertNotIn(present_sig, out["missing_signals"])
        self.assertIn("PUBLISHER", out["missing_signals"])


class TestLocalhostHttpIntegration(unittest.TestCase):
    def setUp(self):
        os.environ["SIDECAR_QUIET"] = "1"
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp_cfg_path = os.path.join(self.tmp_dir.name, "config.json")
        with open(os.path.join(REPO_ROOT, "config", "library_config.json"), "r", encoding="utf-8") as f:
            cfg = json.load(f)
        cfg["storage"]["db_path"] = os.path.join(self.tmp_dir.name, "library.db")
        cfg["storage"]["covers_dir"] = os.path.join(self.tmp_dir.name, "covers")
        cfg["online_lookup"]["enabled"] = False
        with open(self.tmp_cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)

        self.httpd = create_server(
            config_path=self.tmp_cfg_path,
            base_dir=REPO_ROOT,
            host="127.0.0.1",
            port=0,  # ephemeral free port
        )
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp_dir.cleanup()

    def _req_json(self, method: str, path: str, payload=None):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_mobile_ui_and_health_endpoints(self):
        status, health = self._req_json("GET", "/health")
        self.assertEqual(status, 200)
        self.assertTrue(health["ok"])
        self.assertIn("/mobile", health["mobile_url_lan"])

        with urllib.request.urlopen(self.base_url + "/mobile", timeout=10) as resp:
            html = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn('capture="environment"', html)
            self.assertIn("image/jpeg", html)

    def test_ingest_barcode_and_phone_jpg_cover_roundtrip(self):
        jpg_bytes = make_sample_valid_jpeg_bytes()
        jpg_data_uri = "data:image/jpeg;base64," + base64.b64encode(jpg_bytes).decode("ascii")

        status, res = self._req_json(
            "POST",
            "/api/v1/ingest",
            {
                "barcode": "978-0-13-235088-4",
                "title": "Clean Code: A Handbook of Agile Software Craftsmanship",
                "authors": ["Robert C. Martin"],
                "description": "Yazılım mühendisliği ve temiz Python/Java algoritma prensipleri.",
                "image_base64": jpg_data_uri,
                "fetch_online": False,
                "use_llm": False,
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(res["ok"])
        self.assertEqual(res["book"]["isbn13"], "9780132350884")
        self.assertEqual(res["book"]["dewey_code"], "000")
        self.assertEqual(res["cover"]["format"], "JPG")
        self.assertEqual(res["cover"]["url"], "/covers/9780132350884.jpg")
        self.assertNotIn("COVER_JPG", res["book"]["missing_signals"])

        # Fetch the saved JPG cover over HTTP and verify Content-Type + magic bytes
        with urllib.request.urlopen(self.base_url + res["cover"]["url"], timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("Content-Type"), "image/jpeg")
            served = resp.read()
            self.assertEqual(served, jpg_bytes)

        # Verify SQLite persistence via GET /api/v1/books
        status, listing = self._req_json("GET", "/api/v1/books?q=Clean")
        self.assertEqual(status, 200)
        self.assertEqual(listing["count"], 1)
        self.assertEqual(listing["books"][0]["cover_jpg_url"], "/covers/9780132350884.jpg")

    def test_export_csv_endpoint(self):
        with urllib.request.urlopen(self.base_url + "/api/v1/export/csv", timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("text/csv", resp.headers.get("Content-Type"))
            self.assertIn("kutuphane_katalog.csv", resp.headers.get("Content-Disposition"))
            csv_text = resp.read().decode("utf-8-sig")
            self.assertIn("Kayıt Anahtarı;ISBN-13", csv_text)

    def test_reprocess_llm_endpoint(self):
        status, res = self._req_json("POST", "/api/v1/reprocess-llm", {"force_all": True})
        self.assertEqual(status, 200)
        self.assertTrue(res["ok"])
        self.assertIn("processed_count", res)


if __name__ == "__main__":
    unittest.main()
