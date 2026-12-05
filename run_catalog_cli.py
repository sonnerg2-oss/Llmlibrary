"""Command-line interface (CLI) for Library Sidecar cataloging & GitHub Actions workflows."""

from __future__ import annotations

import argparse
import json
import os
import sys

# Ensure stdout uses UTF-8 on Windows
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from engine.pipeline import ingest_book_request, reprocess_books_with_llm
from engine.storage import LibraryStore
from server.app import export_books_to_csv, load_config


def main() -> None:
    parser = argparse.ArgumentParser(description="Library Sidecar CLI Cataloger")
    parser.add_argument("--config", default="config/library_config.json")
    parser.add_argument("--barcode", default=None, help="Process single ISBN/barcode")
    parser.add_argument("--title", default=None, help="Process single book title")
    parser.add_argument("--input-json", default=None, help="Path to batch JSON input file")
    parser.add_argument("--export-csv", default=None, help="Export entire database catalog to CSV path")
    parser.add_argument("--reprocess-llm", action="store_true", help="Re-run LLM cataloging on all stored books")
    parser.add_argument("--use-llm", action="store_true", default=True, help="Use Ollama LLM")
    parser.add_argument("--no-llm", action="store_false", dest="use_llm", help="Disable LLM (Pre-Gate only)")
    parser.add_argument("--model", default=None, help="Override Ollama model name")

    args = parser.parse_args()

    base_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = args.config if os.path.isabs(args.config) else os.path.join(base_dir, args.config)
    config = load_config(config_path)

    if args.model:
        config.setdefault("ollama", {})["model"] = args.model
        os.environ["OLLAMA_MODEL"] = args.model

    db_rel = config.get("storage", {}).get("db_path", "data/library.db")
    db_path = db_rel if os.path.isabs(db_rel) else os.path.join(base_dir, db_rel)
    store = LibraryStore(db_path=db_path)

    # 1. Reprocess stored books if requested
    if args.reprocess_llm:
        print("--> Reprocessing stored books with LLM...")
        res = reprocess_books_with_llm(store, config, force_all=True)
        print(f"--> Done! Processed: {res['processed_count']} books. Errors: {len(res['errors'])}")

    # 2. Process single barcode/title if requested
    if args.barcode or args.title:
        payload = {
            "barcode": args.barcode,
            "title": args.title,
            "use_llm": args.use_llm,
        }
        res = ingest_book_request(payload, config, store, base_dir=base_dir)
        print(json.dumps(res, ensure_ascii=False, indent=2))

    # 3. Process batch JSON input if requested
    if args.input_json:
        with open(args.input_json, "r", encoding="utf-8") as f:
            items = json.load(f)
        if not isinstance(items, list):
            items = [items]
        print(f"--> Processing {len(items)} batch book records...")
        results = []
        for item in items:
            item["use_llm"] = args.use_llm
            res = ingest_book_request(item, config, store, base_dir=base_dir)
            results.append(res)
        print(f"--> Batch cataloging finished ({len(results)} items).")

    # 4. Export CSV if requested
    if args.export_csv:
        books = store.list_books(limit=10000)
        csv_bytes = export_books_to_csv(books)
        with open(args.export_csv, "wb") as f:
            f.write(csv_bytes)
        print(f"--> Catalog exported to CSV: {args.export_csv} ({len(books)} books)")


if __name__ == "__main__":
    main()
