"""Program-independent Localhost HTTP Sidecar Server (Pure Python stdlib)."""

from __future__ import annotations

import csv
import io
import json
import os
import socket
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from engine.cover_store import decode_base64_image, save_cover_jpg
from engine.isbn_utils import normalize_barcode
from engine.llm_cataloger import check_ollama_health
from engine.pipeline import ingest_book_request, reprocess_books_with_llm
from engine.storage import LibraryStore


def get_lan_ip() -> str:
    """Detect local Wi-Fi/LAN IPv4 address for phone camera connection."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        sock.close()


def export_books_to_csv(books: List[Dict[str, Any]]) -> bytes:
    """Generate Excel-compatible UTF-8 BOM CSV bytes with semicolon delimiter."""
    output = io.StringIO()
    writer = csv.writer(output, delimiter=";", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(
        [
            "Kayıt Anahtarı",
            "ISBN-13",
            "ISBN-10",
            "Barkod",
            "Kitap Adı",
            "Yazar(lar)",
            "Yayıncı",
            "Yayın Yılı",
            "Dil",
            "Açıklama",
            "Dewey Kodu",
            "Dewey Etiketi",
            "Kategori",
            "Özet",
            "Anahtar Kelimeler",
            "Eksik Sinyaller",
            "Kapak JPG URL",
        ]
    )
    for b in books:
        writer.writerow(
            [
                b.get("record_key") or "",
                b.get("isbn13") or "",
                b.get("isbn10") or "",
                b.get("barcode_raw") or "",
                b.get("title") or "",
                ", ".join(b.get("authors") or []),
                b.get("publisher") or "",
                b.get("publish_year") or "",
                b.get("language") or "",
                b.get("description") or "",
                b.get("dewey_code") or "",
                b.get("dewey_label") or "",
                b.get("category") or "",
                " ".join(b.get("summary") or []),
                ", ".join(b.get("keywords") or []),
                ", ".join(b.get("missing_signals") or []),
                b.get("cover_jpg_url") or "",
            ]
        )
    return output.getvalue().encode("utf-8-sig")


def load_config(config_path: str) -> Dict[str, Any]:
    with open(config_path, "r", encoding="utf-8") as f:
        return json.load(f)


class SidecarHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        config: Dict[str, Any],
        store: LibraryStore,
        base_dir: str,
    ) -> None:
        self.config = config
        self.store = store
        self.base_dir = os.path.abspath(base_dir)
        super().__init__(server_address, SidecarRequestHandler)


class SidecarRequestHandler(BaseHTTPRequestHandler):
    server: SidecarHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        if os.environ.get("SIDECAR_QUIET") == "1":
            return
        super().log_message(format, *args)

    def _send_cors(self) -> None:
        if self.server.config.get("server", {}).get("allow_cors", True):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _send_json(self, status: int, data: Dict[str, Any]) -> None:
        raw = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._send_cors()
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, status: int, content_type: str, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self._send_cors()
        self.end_headers()
        self.wfile.write(payload)

    def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None, "Invalid Content-Length"
        if length <= 0 or length > 15 * 1024 * 1024:
            return None, "Body empty or exceeds 15 MB limit"
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                return None, "JSON body must be an object"
            return parsed, None
        except Exception as exc:
            return None, f"Invalid JSON: {exc}"

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._send_cors()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/mobile"):
            html_path = os.path.join(self.server.base_dir, "web", "mobile.html")
            if not os.path.exists(html_path):
                self._send_json(404, {"ok": False, "error": "mobile.html not found"})
                return
            with open(html_path, "rb") as f:
                self._send_bytes(200, "text/html; charset=utf-8", f.read())
            return

        if path == "/health":
            ollama_cfg = self.server.config.get("ollama", {})
            llm_mode = ollama_cfg.get("mode", "github_actions")
            ollama_url = ollama_cfg.get("url", "http://localhost:11434/api/chat")
            if llm_mode == "github_actions" and os.environ.get("GITHUB_ACTIONS") != "true":
                ollama_ok, models = False, []
            else:
                ollama_ok, models = check_ollama_health(ollama_url, timeout=1, api_key=ollama_cfg.get("api_key"))
            port = self.server.server_address[1]
            lan_ip = get_lan_ip()
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "library-sidecar-v1",
                    "llm_mode": llm_mode,
                    "github_repo": ollama_cfg.get("github_repo", "sonnerg2-oss/Llmlibrary"),
                    "ollama_online": ollama_ok,
                    "ollama_models": models,
                    "configured_model": ollama_cfg.get("model", "gemma3:4b"),
                    "mobile_url_sodonetwork": f"http://sodonetwork.com:{port}/mobile",
                    "mobile_url_localhost": f"http://localhost:{port}/mobile",
                    "mobile_url_lan": f"http://{lan_ip}:{port}/mobile",
                },
            )
            return

        if path == "/api/v1/config":
            self._send_json(200, {"ok": True, "config": self.server.config})
            return

        if path == "/api/v1/books":
            q = (qs.get("q") or [""])[0]
            limit = int((qs.get("limit") or ["50"])[0])
            books = self.server.store.list_books(query=q, limit=min(max(limit, 1), 200))
            self._send_json(200, {"ok": True, "count": len(books), "books": books})
            return

        if path in ("/api/v1/export/csv", "/api/v1/export/excel"):
            q = (qs.get("q") or [""])[0]
            books = self.server.store.list_books(query=q, limit=5000)
            csv_bytes = export_books_to_csv(books)
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8-sig")
            self.send_header("Content-Disposition", 'attachment; filename="kutuphane_katalog.csv"')
            self.send_header("Content-Length", str(len(csv_bytes)))
            self._send_cors()
            self.end_headers()
            self.wfile.write(csv_bytes)
            return

        if path.startswith("/api/v1/books/"):
            key = urllib.parse.unquote(path[len("/api/v1/books/"):]).strip("/")
            book = self.server.store.get_book(key)
            if not book:
                self._send_json(404, {"ok": False, "error": f"Book not found: {key}"})
                return
            self._send_json(200, {"ok": True, "book": book})
            return

        if path.startswith("/covers/"):
            fname = os.path.basename(urllib.parse.unquote(path[len("/covers/"):]))
            if not fname.lower().endswith(".jpg"):
                self._send_json(400, {"ok": False, "error": "Only .jpg covers are served"})
                return
            covers_rel = self.server.config.get("storage", {}).get("covers_dir", "data/covers")
            covers_dir = covers_rel if os.path.isabs(covers_rel) else os.path.join(self.server.base_dir, covers_rel)
            full_path = os.path.join(covers_dir, fname)
            if not os.path.isfile(full_path):
                self._send_json(404, {"ok": False, "error": f"Cover JPG not found: {fname}"})
                return
            with open(full_path, "rb") as f:
                self._send_bytes(200, "image/jpeg", f.read())
            return

        self._send_json(404, {"ok": False, "error": f"Unknown endpoint: {path}"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/v1/validate-barcode":
            body, err = self._read_json_body()
            if err or body is None:
                self._send_json(400, {"ok": False, "error": err})
                return
            info = normalize_barcode(str(body.get("barcode") or body.get("isbn") or ""))
            self._send_json(200, {"ok": True, "barcode": info})
            return

        if path == "/api/v1/ingest":
            body, err = self._read_json_body()
            if err or body is None:
                self._send_json(400, {"ok": False, "error": err})
                return
            res = ingest_book_request(
                payload=body,
                config=self.server.config,
                store=self.server.store,
                base_dir=self.server.base_dir,
            )
            status = 200 if res.get("ok") else 400
            self._send_json(status, res)
            return

        if path == "/api/v1/reprocess-llm":
            body, _ = self._read_json_body()
            force_all = bool((body or {}).get("force_all", False))
            limit = int((body or {}).get("limit", 100))
            res = reprocess_books_with_llm(
                store=self.server.store,
                config=self.server.config,
                limit=limit,
                force_all=force_all,
            )
            self._send_json(200, res)
            return

        if path.startswith("/api/v1/books/") and path.endswith("/cover"):
            key = urllib.parse.unquote(path[len("/api/v1/books/") : -len("/cover")]).strip("/")
            book = self.server.store.get_book(key)
            if not book:
                self._send_json(404, {"ok": False, "error": f"Book not found: {key}"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_json(400, {"ok": False, "error": err})
                return
            raw_bytes, img_err = decode_base64_image(str(body.get("image_base64") or ""))
            if img_err or raw_bytes is None:
                self._send_json(400, {"ok": False, "error": img_err})
                return
            covers_rel = self.server.config.get("storage", {}).get("covers_dir", "data/covers")
            covers_dir = covers_rel if os.path.isabs(covers_rel) else os.path.join(self.server.base_dir, covers_rel)
            saved = save_cover_jpg(raw_bytes, covers_dir=covers_dir, file_stem=book["record_key"])
            if not saved["saved"]:
                self._send_json(400, {"ok": False, "error": saved["error"]})
                return
            updated = self.server.store.update_cover(book["record_key"], str(saved["path"]), str(saved["url"]))
            self._send_json(200, {"ok": True, "cover": saved, "book": updated})
            return

        self._send_json(404, {"ok": False, "error": f"Unknown endpoint: {path}"})


def create_server(
    config_path: str,
    base_dir: str,
    host: Optional[str] = None,
    port: Optional[int] = None,
) -> SidecarHTTPServer:
    config = load_config(config_path)
    srv_cfg = config.get("server", {})
    bind_host = host if host is not None else srv_cfg.get("host", "0.0.0.0")
    bind_port = port if port is not None else int(srv_cfg.get("port", 8090))

    db_rel = config.get("storage", {}).get("db_path", "data/library.db")
    db_path = db_rel if os.path.isabs(db_rel) else os.path.join(base_dir, db_rel)
    store = LibraryStore(db_path=db_path)

    return SidecarHTTPServer((bind_host, bind_port), config=config, store=store, base_dir=base_dir)
