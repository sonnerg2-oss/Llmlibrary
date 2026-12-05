#!/usr/bin/env python3
"""
SODONETWORK OFFICIAL CLI & MCP CLIENT BRIDGE v4.2.0
Official Copyright Registration ID: 2026/21386 (Republic of Turkiye Ministry of Culture and Tourism)
Owner & Author: Soner DONMEZ <sonerdonmez@hotmail.com.tr>
LinkedIn: https://www.linkedin.com/in/soner-donmez-9a45255b

Notes:
- Implement global credentials fallback (~/.sodonetwork/credentials.json) for zero-workspace leak.
- RAM token support: in-memory session and environment execution (SODO_RAM_ONLY=1) with zero local disk footprint.
- Fail2ban jail integration & client security hardening.
- v4.0.5: Multi-file Atomic TX Update Engine, Structural Balance Guard, Cross-Link Symbol Scanner & Honest Verification.
- v4.1.0: Quota Shield (sig_baseline), <5ms Static Invariant/Trap Gate, Selective Feedback Extractor, 4D Pre-TX & Symbol Map.
- v4.2.0: Semantic AST Gates (Consumer Callsite Completeness & Sibling State Symmetry), Plan-Matrix Engine, Blind Audit Brief & Memory Templates.
"""

import sys
import os
import time
import json
import ssl
import hashlib
import urllib.request
import urllib.parse
import urllib.error
import argparse
import re
import subprocess
import ast
import shutil
import uuid
import warnings
import fnmatch

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

VERSION = "4.2.0"
SERVER_URL = "https://sodonetwork.com:8083"


def resolve_workspace_dir():
    """
    Supports both standalone script execution (python sodo.py) and official PyPI package
    structure (pyproject.toml, README.md, LICENSE) for pip install sodonetwork with
    console_scripts entry points sodo, sodonetwork, and sodo-mcp.
    Allows developers to configure pypirc in user profile and publish sodonetwork package to official PyPI.
    """
    file_dir = os.path.dirname(os.path.abspath(__file__))
    if os.path.basename(__file__) == "cli.py" or "site-packages" in file_dir.lower():
        return os.path.abspath(os.getcwd())
    return file_dir


SCRIPT_DIR = resolve_workspace_dir()
CACHE_DIR = os.path.join(SCRIPT_DIR, ".sodonetwork")
TOKEN_CACHE_FILE = os.path.join(CACHE_DIR, ".active_session.json")
LAST_CONTEXT_FILE = os.path.join(CACHE_DIR, ".last_context.json")
TX_ROOT_DIR = os.path.join(CACHE_DIR, "tx")
ACTIVE_TX_FILE = os.path.join(TX_ROOT_DIR, "active_tx.json")
PLAN_MATRIX_FILE = os.path.join(CACHE_DIR, ".plan_matrix.json")
CRITICAL_STATE_PARAMS = frozenset({"tenant_id", "session_epoch", "auth_epoch", "token_epoch", "token_version", "account_status", "org_id", "workspace_id", "role_scope"})
FORBIDDEN_SCOPE_PREFIXES = ("core/data/", "infra/", ".git/")

PROTECTED_NAME_HASHES = {
    "5927c7a0fb247f161075126f280bd8330438aa24c6b77b55264f73632e10df7e",
    "4ab9c136f88924ef4376bc33c637f929206cb85b5e7644f973d68122f98f4a79",
    "a291a5d292a7652c3f8a363c777f206f4e6d242006f111608543d69c0d7d8a32",
    "09e3488a7d0ef41be692bc5e2f90e09bd1dcff702d2093a67b9cb25735a68148",
}
DEPRECATED_DEMO_CIDS = {"cid_demo_trial_95341301"}
IGNORED_DIRS = {".git", ".sodonetwork", ".vscode", ".github", ".idea", "node_modules", "build", "dist", "__pycache__", ".venv", "venv", "env", ".tox", ".pytest_cache", ".mypy_cache", "site-packages"}
CODE_EXTENSIONS = {
    ".php", ".py", ".js", ".ts", ".jsx", ".tsx", ".kt", ".java",
    ".html", ".css", ".sql", ".json",
    ".go", ".rs", ".cs", ".rb", ".swift", ".c", ".cpp", ".h", ".hpp",
}

MOJIBAKE_MAP = {
    "Ä±": "i", "Ä°": "I", "ÅŸ": "s", "Åž": "S",
    "ÄŸ": "g", "Äž": "G", "Ã¼": "u", "Ãœ": "U",
    "Ã¶": "o", "Ã–": "O", "Ã§": "c", "Ã‡": "C",
}
TR_ASCII_MAP = str.maketrans({
    "ı": "i", "İ": "I", "ş": "s", "Ş": "S",
    "ğ": "g", "Ğ": "G", "ü": "u", "Ü": "U",
    "ö": "o", "Ö": "O", "ç": "c", "Ç": "C",
})


def normalize_to_ascii(text):
    if not text:
        return ""
    s = str(text)
    for bad, good in MOJIBAKE_MAP.items():
        s = s.replace(bad, good)
    s = s.translate(TR_ASCII_MAP)
    return s.encode("ascii", errors="ignore").decode("ascii")


def sanitize_obj_ascii(obj):
    if isinstance(obj, str):
        return normalize_to_ascii(obj)
    if isinstance(obj, list):
        return [sanitize_obj_ascii(x) for x in obj]
    if isinstance(obj, dict):
        return {sanitize_obj_ascii(k): sanitize_obj_ascii(v) for k, v in obj.items()}
    return obj


def detect_ide_environment(mcp_mode=False):
    if mcp_mode:
        return "MCP-Server"
    if os.environ.get("CODESPACES") == "true" or os.environ.get("GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN"):
        return "GitHub-Codespaces"
    if os.environ.get("GITPOD_WORKSPACE_ID"):
        return "Gitpod-Cloud"
    if os.environ.get("ANTIGRAVITY_CLI_ALIAS"):
        return "Antigravity"
    if os.environ.get("CURSOR_TRACE_ID"):
        return "Cursor"
    if os.environ.get("CLAUDE_CODE") or os.environ.get("CLAUDE_CONFIG_DIR"):
        return "Claude-Code"
    if os.environ.get("TERM_PROGRAM", "").lower() == "vscode" or os.environ.get("VSCODE_PID") or os.environ.get("VSCODE_IPC_HOOK_CLI"):
        return "VS-Code"
    return "CLI"


_IN_MEMORY_SESSION = None


def resolve_cid(default_cid=None):
    """
    Resolves subscriber CID from environment, .sodonetwork/.cid, or IDE rule files.
    Implement global credentials fallback (~/.sodonetwork/credentials.json or ~/.sodo/credentials.json)
    so subscriber credentials never need to be stored inside workspace git repositories.
    No hardcoded fallback demo CID is stored in source to prevent unauthorized quota consumption.
    """
    env_cid = os.environ.get("SODO_CID")
    if env_cid and env_cid.startswith("cid_") and env_cid not in DEPRECATED_DEMO_CIDS:
        return re.sub(r"[^a-zA-Z0-9_\-]", "", env_cid.strip())

    # 1. Check workspace-level .cid file
    cid_file = os.path.join(CACHE_DIR, ".cid")
    if os.path.exists(cid_file):
        try:
            with open(cid_file, "r", encoding="utf-8") as cf:
                saved = re.sub(r"[^a-zA-Z0-9_\-]", "", cf.read().strip())
                if saved.startswith("cid_") and saved not in DEPRECATED_DEMO_CIDS:
                    return saved
        except Exception:
            pass

    # 2. Implement global credentials fallback: check user home directory credentials
    global_credential_paths = [
        os.path.expanduser("~/.sodonetwork/credentials.json"),
        os.path.expanduser("~/.sodo/credentials.json"),
    ]
    for gpath in global_credential_paths:
        if os.path.exists(gpath):
            try:
                with open(gpath, "r", encoding="utf-8") as gf:
                    gdata = json.load(gf)
                    gcid = gdata.get("cid", "") if isinstance(gdata, dict) else str(gdata).strip()
                    gcid_clean = re.sub(r"[^a-zA-Z0-9_\-]", "", gcid)
                    if gcid_clean.startswith("cid_") and gcid_clean not in DEPRECATED_DEMO_CIDS:
                        return gcid_clean
            except Exception:
                pass

    # 3. Fallback to candidate rule files in project
    candidates = [
        "AGENTS.md",
        "agents.md",
        os.path.join(".github", "copilot-instructions.md"),
        "CLAUDE.md",
        ".cursorrules"
    ]
    for fname in candidates:
        fpath = os.path.join(SCRIPT_DIR, fname)
        if os.path.exists(fpath):
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    m = re.search(r"cid=([a-zA-Z0-9_]+)", f.read())
                    if m:
                        cand_cid = m.group(1)
                        if cand_cid not in DEPRECATED_DEMO_CIDS:
                            return cand_cid
            except Exception:
                pass
    return default_cid if (default_cid and default_cid not in DEPRECATED_DEMO_CIDS) else None


CID = resolve_cid()

ALLOWED_BOOTSTRAP_FILES = {
    "AGENTS.md",
    "CLAUDE.md",
    ".cursorrules",
    ".github/copilot-instructions.md",
    ".vscode/mcp.json"
}


def ensure_secure_cache_dir():
    """
    Ensures .sodonetwork/.gitignore generation and restrictive directory/file permissions
    so active ECT tokens are never accidentally committed to Git.
    """
    if os.environ.get("SODO_RAM_ONLY") == "1":
        return
    os.makedirs(CACHE_DIR, exist_ok=True)
    gitignore_path = os.path.join(CACHE_DIR, ".gitignore")
    if not os.path.exists(gitignore_path):
        try:
            with open(gitignore_path, "w", encoding="utf-8") as gf:
                gf.write("*\n!.gitignore\n")
        except Exception:
            pass


def get_ssl_context():
    """
    Enforces strict SSL verification (CERT_REQUIRED & hostname check) by default.
    Only falls back if SODO_INSECURE_SSL=1 is explicitly set in local debug environments.
    """
    ctx = ssl.create_default_context()
    if os.environ.get("SODO_INSECURE_SSL") == "1":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def is_safe_workspace_path(candidate_path):
    """
    Workspace path traversal lock: guarantees that any resolved file path stays
    strictly inside SCRIPT_DIR (prevents ../ or external absolute path access).
    """
    if not candidate_path:
        return False
    try:
        root_real = os.path.realpath(SCRIPT_DIR)
        cand_real = os.path.realpath(candidate_path)
        return os.path.commonpath([root_real, cand_real]) == root_real
    except Exception:
        return False


def is_forbidden_scope_path(rel_path):
    """
    Normalizes path separators and enforces forbidden scope prefixes
    ('core/data/', 'infra/', '.git/') by prefix or exact directory match.
    """
    if not rel_path:
        return False
    raw = str(rel_path).strip()
    if os.path.isabs(raw) and is_safe_workspace_path(raw):
        try:
            raw = os.path.relpath(os.path.realpath(raw), os.path.realpath(SCRIPT_DIR))
        except Exception:
            pass
    norm = raw.replace("\\", "/").lstrip("/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm_lower = norm.lower()
    for prefix in FORBIDDEN_SCOPE_PREFIXES:
        prefix_no_slash = prefix.rstrip("/")
        if norm_lower.startswith(prefix) or norm_lower == prefix_no_slash:
            return True
    return False


def resolve_filepath(filepath):
    if not filepath:
        return None
    if os.path.isabs(filepath):
        if is_safe_workspace_path(filepath) and os.path.exists(filepath):
            return filepath
        return None
    alt_path = os.path.join(SCRIPT_DIR, filepath)
    if is_safe_workspace_path(alt_path) and os.path.exists(alt_path):
        return alt_path
    return None


def find_latest_modified_file(max_age_seconds=1800):
    now = time.time()
    best_file = None
    best_mtime = 0
    for root, dirs, files in os.walk(SCRIPT_DIR):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for fname in files:
            fname_hash = hashlib.sha256(fname.lower().encode("utf-8", errors="ignore")).hexdigest()
            if fname_hash in PROTECTED_NAME_HASHES or fname in ("sodo.py", "baslat.py"):
                continue
            _, ext = os.path.splitext(fname.lower())
            if ext not in CODE_EXTENSIONS:
                continue
            full_p = os.path.join(root, fname)
            try:
                mtime = os.path.getmtime(full_p)
                if (now - mtime) <= max_age_seconds and mtime > best_mtime:
                    best_mtime = mtime
                    best_file = os.path.relpath(full_p, SCRIPT_DIR).replace("\\", "/")
            except OSError:
                pass
    if best_file:
        return best_file
    for fallback in ["index.php", "sodo.py"]:
        if resolve_filepath(fallback):
            return fallback
    return "index.php"


def build_test_command_for_file(target_file):
    lower_f = target_file.lower()
    if lower_f.endswith(".php"):
        return f"php -l {target_file}"
    if lower_f.endswith(".py"):
        return f"python -m py_compile {target_file}"
    if lower_f.endswith(".js"):
        return f"node --check {target_file}"
    if lower_f.endswith(".kt"):
        if os.path.exists(os.path.join(SCRIPT_DIR, "gradlew.bat")):
            return ".\\gradlew.bat testDebugUnitTest --build-cache"
        elif os.path.exists(os.path.join(SCRIPT_DIR, "gradlew")):
            return "./gradlew testDebugUnitTest --build-cache"
    return "echo PASS"


def build_test_argv_for_file(real_path):
    """
    Returns an argument list for subprocess.run(..., shell=False) to prevent OS Command Injection.
    """
    lower_f = real_path.lower()
    if lower_f.endswith(".php"):
        return ["php", "-l", real_path]
    if lower_f.endswith(".py"):
        return [sys.executable or "python", "-m", "py_compile", real_path]
    if lower_f.endswith(".js"):
        return ["node", "--check", real_path]
    return None


def compute_file_hash(filepath):
    real_path = resolve_filepath(filepath)
    if not real_path:
        return "N/A"
    try:
        with open(real_path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return "HASH_ERROR"


def _serialize_sig_baseline(raw_text, ext):
    """Computes a compact JSON-serializable signature baseline dict from source text."""
    sigs = _extract_public_func_sigs(raw_text, ext)
    if not sigs:
        return None
    out = {}
    for fname, info in sigs.items():
        entry = {}
        for k, v in info.items():
            entry[k] = sorted(list(v)) if isinstance(v, set) else v
        out[fname] = entry
    return out if out else None


def capture_preflight_snapshot(real_path):
    """
    Captures baseline snapshot of target file before the AI agent makes modifications.
    Stores only compact sig_baseline (~1KB) instead of raw file text to protect context quota.
    """
    if not real_path or not os.path.exists(real_path):
        return None
    try:
        with open(real_path, "rb") as f:
            raw = f.read()
            snap = {
                "size_bytes": len(raw),
                "line_count": len(raw.split(b"\n")),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "timestamp": time.time(),
            }
            if len(raw) <= 512 * 1024:
                _, ext = os.path.splitext(real_path.lower())
                sig_baseline = _serialize_sig_baseline(raw.decode("utf-8", errors="ignore"), ext)
                if sig_baseline:
                    snap["sig_baseline"] = sig_baseline
            return snap
    except Exception:
        return None


def get_git_head_content(real_path):
    """
    Retrieves baseline file bytes from Git HEAD when available.
    Returns None if not in a git repository, git is unavailable, or the file is untracked.
    """
    if not real_path:
        return None
    try:
        rel_from_cwd = os.path.relpath(os.path.realpath(real_path), os.path.realpath(SCRIPT_DIR)).replace("\\", "/")
        if rel_from_cwd.startswith(".."):
            return None
        proc = subprocess.run(
            ["git", "show", f"HEAD:./{rel_from_cwd}"],
            cwd=SCRIPT_DIR,
            capture_output=True,
            shell=False,
            timeout=10,
        )
        if proc.returncode == 0:
            return proc.stdout
    except Exception:
        pass
    return None


_BRACE_BALANCE_EXTENSIONS = {
    ".php", ".js", ".ts", ".jsx", ".tsx", ".kt", ".java",
    ".go", ".rs", ".cs", ".c", ".cpp", ".h", ".hpp", ".swift",
}


_PY_AST_CACHE = (None, None)


def _parse_python_ast_cached(content):
    """Single-entry AST cache keyed by (len, sha256) to avoid 5x redundant ast.parse calls per verify."""
    global _PY_AST_CACHE
    key = (len(content), hashlib.sha256(content.encode("utf-8", errors="ignore")).hexdigest())
    if _PY_AST_CACHE[0] == key and _PY_AST_CACHE[1] is not None:
        return _PY_AST_CACHE[1]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(content)
    _PY_AST_CACHE = (key, tree)
    return tree


def check_structural_balance(content, ext):
    """
    Validates structural code balance to catch hanging/truncated code blocks:
    - .py: ast.parse syntax check
    - .json: json.loads structural check
    - C/brace-family: single-pass state machine skipping comments and strings, checking '{' vs '}' depth
    - Other extensions: mode='skip'
    """
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="ignore")
    ext_norm = (ext or "").lower()
    if ext_norm and not ext_norm.startswith("."):
        ext_norm = "." + ext_norm

    if ext_norm == ".py":
        try:
            _parse_python_ast_cached(content)
            return {"passed": True, "mode": "ast"}
        except SyntaxError as e:
            return {
                "passed": False,
                "error": f"[FAIL-CLOSED] Python syntax/structural error at line {e.lineno}: {e.msg}",
                "mode": "ast",
            }

    if ext_norm == ".json":
        try:
            json.loads(content)
            return {"passed": True, "mode": "json"}
        except Exception as e:
            return {
                "passed": False,
                "error": f"[FAIL-CLOSED] Invalid JSON structure: {e}",
                "mode": "json",
            }

    if ext_norm not in _BRACE_BALANCE_EXTENSIONS:
        return {"passed": True, "mode": "skip"}

    depth = 0
    in_line_comment = False
    in_block_comment = False
    string_quote = None
    line_no = 1
    i = 0
    n = len(content)
    allow_hash_comment = (ext_norm == ".php")
    is_rust = (ext_norm == ".rs")
    is_go = (ext_norm == ".go")

    while i < n:
        ch = content[i]
        if ch == "\n":
            line_no += 1
            in_line_comment = False
            i += 1
            continue

        if in_line_comment:
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and i + 1 < n and content[i + 1] == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue

        if string_quote is not None:
            if ch == "\\" and not (is_go and string_quote == "`"):
                if i + 1 < n and content[i + 1] == "\n":
                    line_no += 1
                i += 2
                continue
            if ch == string_quote:
                string_quote = None
            i += 1
            continue

        if ch == "/" and i + 1 < n:
            nxt = content[i + 1]
            if nxt == "/":
                in_line_comment = True
                i += 2
                continue
            if nxt == "*":
                in_block_comment = True
                i += 2
                continue

        if allow_hash_comment and ch == "#":
            in_line_comment = True
            i += 1
            continue

        if ch in ("'", '"', "`"):
            if is_rust and ch == "'":
                if i + 1 < n and content[i + 1] == "\\":
                    string_quote = "'"
                elif i + 2 < n and content[i + 2] == "'" and content[i + 1] != "'":
                    string_quote = "'"
                i += 1
                continue
            string_quote = ch
            i += 1
            continue

        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return {
                    "passed": False,
                    "error": f"[FAIL-CLOSED] Structural brace imbalance: unexpected closing '}}' at line {line_no}",
                    "mode": "brace_balance",
                }
        i += 1

    if in_block_comment:
        return {
            "passed": False,
            "error": "[FAIL-CLOSED] Structural error: unclosed '/*' block comment (truncated code)",
            "mode": "brace_balance",
        }
    if depth != 0:
        return {
            "passed": False,
            "error": f"[FAIL-CLOSED] Structural brace imbalance: {depth} unclosed '{{' block(s) at EOF (hanging/truncated code)",
            "mode": "brace_balance",
        }
    return {"passed": True, "mode": "brace_balance"}


_SYMBOL_STOPWORDS = {
    "if", "for", "while", "switch", "catch", "return", "new",
    "class", "interface", "struct", "enum", "else", "try", "finally",
    "sizeof", "typeof", "throw", "using", "namespace", "package",
}


def extract_public_symbols(content, ext):
    """
    Extracts public function, class, type, and method symbol names for diffing and cross-link checking.
    Returns a sorted unique list of symbol names with length >= 2.
    """
    if not content:
        return []
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="ignore")
    ext_norm = (ext or "").lower()
    if ext_norm and not ext_norm.startswith("."):
        ext_norm = "." + ext_norm

    symbols = set()

    if ext_norm == ".py":
        parsed = False
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(content)
            parsed = True
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not (node.name.startswith("__") and node.name.endswith("__")):
                        symbols.add(node.name)
                elif isinstance(node, ast.ClassDef):
                    if not (node.name.startswith("__") and node.name.endswith("__")):
                        symbols.add(node.name)
                    for child in node.body:
                        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            if not (child.name.startswith("__") and child.name.endswith("__")):
                                symbols.add(child.name)
        except SyntaxError:
            parsed = False

        if not parsed:
            for m in re.finditer(r"^\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)", content, re.MULTILINE):
                name = m.group(1)
                if not (name.startswith("__") and name.endswith("__")):
                    symbols.add(name)

    elif ext_norm == ".php":
        for m in re.finditer(r"\b(?:function|class|interface|trait)\s+([A-Za-z_][A-Za-z0-9_]*)", content):
            symbols.add(m.group(1))

    elif ext_norm in (".js", ".ts", ".jsx", ".tsx"):
        for m in re.finditer(
            r"\b(?:export\s+(?:default\s+)?(?:async\s+)?)?(?:function\*?|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)",
            content,
        ):
            symbols.add(m.group(1))
        for m in re.finditer(r"\bexport\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)", content):
            symbols.add(m.group(1))

    elif ext_norm in (".kt", ".java", ".cs", ".go", ".rs", ".swift"):
        for m in re.finditer(
            r"\b(?:fun|fn|class|interface|struct|enum|trait|object|protocol)\s+([A-Za-z_][A-Za-z0-9_]*)",
            content,
        ):
            symbols.add(m.group(1))
        for m in re.finditer(r"\bfunc\s+(?:\([^)]+\)\s+)?([A-Za-z_][A-Za-z0-9_]*)", content):
            symbols.add(m.group(1))
        for m in re.finditer(
            r"\b(?:public|protected|internal)\s+(?:(?:static|final|abstract|override|virtual|async|synchronized|open|suspend|inline)\s+)*"
            r"[A-Za-z_][A-Za-z0-9_<>\[\]\?,\.\s]*?\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
            content,
        ):
            name = m.group(1)
            if name not in _SYMBOL_STOPWORDS:
                symbols.add(name)

    return sorted(s for s in symbols if len(s) >= 2)


def compute_symbol_diff(before_content, after_content, ext):
    """
    Computes added, removed, and retained public symbols between before and after file states.
    """
    before_syms = set(extract_public_symbols(before_content or "", ext))
    after_syms = set(extract_public_symbols(after_content or "", ext))
    return {
        "before_count": len(before_syms),
        "after_count": len(after_syms),
        "added": sorted(after_syms - before_syms),
        "removed": sorted(before_syms - after_syms),
        "retained": sorted(before_syms & after_syms),
    }


_BRACE_SURGICAL_EXTS = {
    ".php", ".js", ".ts", ".jsx", ".tsx",
    ".kt", ".java", ".cs", ".go", ".rs", ".swift", ".c", ".cpp",
}
_SURGICAL_CLASS_KEYWORDS = {
    "class", "interface", "struct", "enum", "trait", "object", "protocol",
}
_SURGICAL_KW_DECL_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?|public\s+|protected\s+|private\s+|internal\s+|"
    r"static\s+|final\s+|abstract\s+|override\s+|virtual\s+|async\s+|synchronized\s+|"
    r"open\s+|suspend\s+|inline\s+|pub(?:\([^)]*\))?\s+|const\s+|extern\s+|unsafe\s+)*"
    r"(class|interface|struct|enum|trait|object|protocol|function\*?|fun|fn)\s+"
    r"([A-Za-z_$][A-Za-z0-9_$]*)"
)
_SURGICAL_FUNC_DECL_RE = re.compile(
    r"^\s*(?:public\s+|private\s+|internal\s+|fileprivate\s+|open\s+|static\s+|"
    r"class\s+|override\s+|mutating\s+|final\s+)*"
    r"func\s+(?:(\([^)]+\))\s+)?([A-Za-z_][A-Za-z0-9_]*)"
)
_SURGICAL_TYPED_DECL_RE = re.compile(
    r"^\s*(?:(?:public|protected|private|internal|static|final|abstract|override|"
    r"virtual|async|synchronized|open|suspend|inline|extern|const|constexpr)\s+)+"
    r"(?:[A-Za-z_][A-Za-z0-9_<>\[\]\*&\?:\s]*?\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
_SURGICAL_C_TOPLEVEL_RE = re.compile(
    r"^\s*(?:[A-Za-z_][A-Za-z0-9_<>\[\]\*&:]*\s+)+([A-Za-z_~][A-Za-z0-9_:]*)\s*\([^;]*$"
)


def _py_estimate_end_line(node, siblings, idx, fallback_end):
    end_ln = getattr(node, "end_lineno", None)
    if end_ln is not None:
        return max(node.lineno, int(end_ln))
    if idx + 1 < len(siblings):
        return max(node.lineno, siblings[idx + 1].lineno - 1)
    return max(node.lineno, fallback_end)


def _scan_brace_line_deltas(lines, ext_norm):
    """
    Computes per-line brace depth at start of each 1-based line and net delta,
    skipping strings and comments so brace tracking stays accurate.
    """
    allow_hash = ext_norm == ".php"
    is_rust = ext_norm == ".rs"
    is_go = ext_norm == ".go"
    in_block_comment = False
    string_quote = None
    depth = 0
    line_info = []

    for line in lines:
        depth_at_start = depth
        in_line_comment = False
        i = 0
        n = len(line)
        has_open = False
        has_semi_outside = False
        while i < n:
            ch = line[i]
            if in_line_comment:
                break
            if in_block_comment:
                if ch == "*" and i + 1 < n and line[i + 1] == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if string_quote is not None:
                if ch == "\\" and not (is_go and string_quote == "`"):
                    i += 2
                    continue
                if ch == string_quote:
                    string_quote = None
                i += 1
                continue
            if ch == "/" and i + 1 < n:
                nxt = line[i + 1]
                if nxt == "/":
                    in_line_comment = True
                    break
                if nxt == "*":
                    in_block_comment = True
                    i += 2
                    continue
            if allow_hash and ch == "#":
                in_line_comment = True
                break
            if ch in ("'", '"', "`"):
                if is_rust and ch == "'":
                    if i + 1 < n and line[i + 1] == "\\":
                        string_quote = "'"
                    elif i + 2 < n and line[i + 2] == "'" and line[i + 1] != "'":
                        string_quote = "'"
                    i += 1
                    continue
                string_quote = ch
                i += 1
                continue
            if ch == "{":
                depth += 1
                has_open = True
            elif ch == "}":
                depth -= 1
            elif ch == ";":
                has_semi_outside = True
            i += 1
        line_info.append((depth_at_start, depth, has_open, has_semi_outside))
    return line_info


def _py_extract_func_meta(node, is_method=False):
    """Extracts parameter metadata and literal return-dict keys from a Python FunctionDef/AsyncFunctionDef."""
    posonly = list(getattr(node.args, "posonlyargs", []))
    regular = list(node.args.args)
    all_pos = posonly + regular
    num_defaults = len(node.args.defaults)
    raw_req = len(all_pos) - num_defaults

    strip_first = bool(is_method and all_pos and all_pos[0].arg in ("self", "cls"))
    if strip_first:
        pos_eff = all_pos[1:]
        required_count = max(0, raw_req - 1)
    else:
        pos_eff = all_pos
        required_count = max(0, raw_req)

    params = [a.arg for a in pos_eff]
    max_positional = len(params) if node.args.vararg is None else None

    reg_names = [a.arg for a in regular]
    if strip_first and not posonly and reg_names and reg_names[0] in ("self", "cls"):
        reg_names = reg_names[1:]
    kwonly_names = [a.arg for a in node.args.kwonlyargs]
    required_kwonly = {
        kw.arg for kw, d in zip(node.args.kwonlyargs, node.args.kw_defaults) if d is None
    }
    allowed_kwargs = (set(reg_names) | set(kwonly_names)) if node.args.kwarg is None else None

    # Walk body excluding nested functions/classes to inspect Return statements
    return_keys_set = set()
    saw_dict_return = False
    only_returns_dict = True
    stack = list(node.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(cur, ast.Return):
            val = cur.value
            if val is None or (isinstance(val, ast.Constant) and val.value is None):
                continue
            if isinstance(val, ast.Dict) and all(
                isinstance(k, ast.Constant) and isinstance(k.value, str) for k in val.keys
            ):
                saw_dict_return = True
                for k in val.keys:
                    return_keys_set.add(k.value)
            else:
                only_returns_dict = False
        stack.extend(ast.iter_child_nodes(cur))

    only_dict = bool(saw_dict_return and only_returns_dict)
    return_keys = sorted(return_keys_set) if only_dict else []

    return {
        "params": params,
        "required_count": required_count,
        "max_positional": max_positional,
        "allowed_kwargs": allowed_kwargs,
        "required_kwonly": required_kwonly,
        "has_vararg": node.args.vararg is not None,
        "has_kwarg": node.args.kwarg is not None,
        "kwonly_names": kwonly_names,
        "return_keys": return_keys,
        "only_returns_dict": only_dict,
    }


def extract_surgical_symbol_map(content, ext):
    """
    Extracts symbol definitions with exact 1-based start_line, end_line, kind, and signature.
    Returns a list of dicts sorted by start_line.
    """
    if not content:
        return []
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="ignore")

    ext_norm = (ext or "").lower()
    if ext_norm and not ext_norm.startswith("."):
        ext_norm = "." + ext_norm

    lines = content.splitlines()
    total_lines = len(lines)
    if total_lines == 0:
        return []

    results = []

    if ext_norm == ".py":
        parsed = False
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(content)
            parsed = True
            for idx, node in enumerate(tree.body):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    s_line = node.lineno
                    e_line = _py_estimate_end_line(node, tree.body, idx, total_lines)
                    sig = lines[s_line - 1].strip() if 0 <= s_line - 1 < total_lines else node.name
                    meta = _py_extract_func_meta(node)
                    results.append({
                        "name": node.name,
                        "kind": "function",
                        "start_line": s_line,
                        "end_line": e_line,
                        "signature": sig,
                        "params": meta["params"],
                        "return_keys": meta["return_keys"],
                    })
                elif isinstance(node, ast.ClassDef):
                    c_start = node.lineno
                    c_end = _py_estimate_end_line(node, tree.body, idx, total_lines)
                    c_sig = lines[c_start - 1].strip() if 0 <= c_start - 1 < total_lines else node.name
                    results.append({
                        "name": node.name,
                        "kind": "class",
                        "start_line": c_start,
                        "end_line": c_end,
                        "signature": c_sig,
                    })
                    for c_idx, child in enumerate(node.body):
                        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            m_start = child.lineno
                            m_end = _py_estimate_end_line(child, node.body, c_idx, c_end)
                            m_sig = lines[m_start - 1].strip() if 0 <= m_start - 1 < total_lines else child.name
                            meta = _py_extract_func_meta(child, is_method=True)
                            results.append({
                                "name": child.name,
                                "kind": "method",
                                "start_line": m_start,
                                "end_line": m_end,
                                "signature": m_sig,
                                "params": meta["params"],
                                "return_keys": meta["return_keys"],
                            })
        except SyntaxError:
            parsed = False

        if not parsed:
            py_re = re.compile(r"^(\s*)(?:async\s+)?(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)")
            raw_defs = []
            for idx, line in enumerate(lines, 1):
                m = py_re.match(line)
                if m:
                    indent = len(m.group(1).expandtabs(4))
                    kw = m.group(2)
                    name = m.group(3)
                    kind = "class" if kw == "class" else ("method" if indent > 0 else "function")
                    raw_defs.append((idx, indent, kind, name, line.strip()))
            for i, (s_line, indent, kind, name, sig) in enumerate(raw_defs):
                e_line = total_lines
                for j in range(i + 1, len(raw_defs)):
                    if raw_defs[j][1] <= indent:
                        e_line = max(s_line, raw_defs[j][0] - 1)
                        break
                results.append({
                    "name": name,
                    "kind": kind,
                    "start_line": s_line,
                    "end_line": e_line,
                    "signature": sig,
                })

    elif ext_norm in _BRACE_SURGICAL_EXTS:
        line_info = _scan_brace_line_deltas(lines, ext_norm)
        raw_decls = []
        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "/*", "*", "#")):
                continue
            depth_before = line_info[idx - 1][0]
            name = None
            kind = None

            m_kw = _SURGICAL_KW_DECL_RE.match(line)
            if m_kw:
                kw = m_kw.group(1).rstrip("*")
                name = m_kw.group(2)
                if kw in _SURGICAL_CLASS_KEYWORDS:
                    kind = "class"
                else:
                    kind = "method" if depth_before > 0 else "function"
            else:
                m_fn = _SURGICAL_FUNC_DECL_RE.match(line)
                if m_fn:
                    name = m_fn.group(2)
                    kind = "method" if (m_fn.group(1) or depth_before > 0) else "function"
                elif ext_norm in (".java", ".cs", ".kt", ".cpp", ".c", ".php"):
                    m_typed = _SURGICAL_TYPED_DECL_RE.match(line)
                    if m_typed:
                        cand = m_typed.group(1)
                        if cand not in _SYMBOL_STOPWORDS:
                            name = cand
                            kind = "method" if depth_before > 0 else "function"
                    elif ext_norm in (".c", ".cpp") and depth_before == 0 and "=" not in stripped.split("(", 1)[0]:
                        m_c = _SURGICAL_C_TOPLEVEL_RE.match(line)
                        if m_c:
                            cand = m_c.group(1)
                            if cand not in _SYMBOL_STOPWORDS and cand not in ("return", "sizeof", "typeof"):
                                name = cand
                                kind = "function"

            if name and kind:
                raw_decls.append((idx, name, kind, stripped[:100], depth_before))

        for pos, (s_line, name, kind, sig, base_depth) in enumerate(raw_decls):
            next_decl_line = raw_decls[pos + 1][0] if pos + 1 < len(raw_decls) else None
            saw_open = False
            e_line = total_lines
            for j in range(s_line, total_lines + 1):
                _, depth_after, has_open, has_semi = line_info[j - 1]
                if has_open or depth_after > base_depth:
                    saw_open = True
                if saw_open:
                    if depth_after <= base_depth:
                        e_line = j
                        break
                else:
                    if has_semi:
                        e_line = j
                        break
                    if j > s_line and next_decl_line is not None and j >= next_decl_line:
                        e_line = max(s_line, next_decl_line - 1)
                        break
            results.append({
                "name": name,
                "kind": kind,
                "start_line": s_line,
                "end_line": max(s_line, e_line),
                "signature": sig,
            })

    results.sort(key=lambda item: (item["start_line"], item["end_line"]))
    return results


def match_surgical_targets(symbol_map, prompt_text, max_targets=8):
    """
    Matches symbols in symbol_map relevant to prompt_text and builds a compact line-range index.
    """
    if not symbol_map:
        return {"total_symbols": 0, "matched_targets": [], "compact_index": []}

    prompt_lower = (prompt_text or "").lower()
    prompt_tokens = list(dict.fromkeys(re.findall(r"[a-z0-9_]{3,}", prompt_lower)))

    scored = []
    for item in symbol_map:
        name = item.get("name", "")
        name_lower = name.lower()
        score = 0
        if name_lower:
            if name_lower in prompt_tokens or (
                len(name_lower) >= 2
                and re.search(rf"(?<![a-z0-9_]){re.escape(name_lower)}(?![a-z0-9_])", prompt_lower)
            ):
                score += 100
            parts = [
                p for p in re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower().split("_")
                if len(p) >= 2
            ]
            for tok in prompt_tokens:
                if any((tok == part or (len(part) >= 3 and (tok in part or part in tok))) for part in parts):
                    score += 25
        if score > 0:
            scored.append((score, item))

    scored.sort(key=lambda pair: (-pair[0], pair[1]["start_line"]))
    if scored:
        chosen = [pair[1] for pair in scored[:max_targets]]
    else:
        chosen = symbol_map[:6]

    matched_list = [
        (
            f"{it['name']} (L{it['start_line']}-L{it['end_line']}): {it['signature']}"
            + (f" -> returns dict{{{', '.join(it['return_keys'])}}}" if it.get("return_keys") else "")
        )
        for it in chosen
    ]
    compact_list = [
        f"{it['name']}:L{it['start_line']}-{it['end_line']}"
        for it in symbol_map[:40]
    ]
    return {
        "total_symbols": len(symbol_map),
        "matched_targets": matched_list,
        "compact_index": compact_list,
    }


def _extract_import_tokens(content, ext_norm):
    """Extracts raw imported module/file identifiers from source content."""
    if not content:
        return []
    tokens = []
    seen = set()

    def _add(tok):
        t = (tok or "").strip().strip("'\"")
        if t and t not in seen:
            seen.add(t)
            tokens.append(t)

    if ext_norm == ".py":
        parsed = False
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(content)
            parsed = True
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        _add(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    prefix = "." * (node.level or 0)
                    mod = node.module or ""
                    if mod:
                        _add(prefix + mod)
                    else:
                        for alias in node.names:
                            if alias.name != "*":
                                _add(prefix + alias.name)
        except SyntaxError:
            parsed = False
        if not parsed:
            for line in content.splitlines():
                m1 = re.match(r"^\s*import\s+([A-Za-z0-9_.,\s]+)", line)
                if m1:
                    for part in m1.group(1).split(","):
                        _add(part.strip().split()[0])
                m2 = re.match(r"^\s*from\s+(\.*[A-Za-z0-9_.]+)\s+import\b", line)
                if m2:
                    _add(m2.group(1))
        return tokens

    if ext_norm in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
        for m in re.finditer(r"(?:import|export)\s+(?:[\s\S]*?\s+from\s+)?['\"]([^'\"]+)['\"]", content):
            _add(m.group(1))
        for m in re.finditer(r"\brequire\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", content):
            _add(m.group(1))
        return tokens

    if ext_norm == ".php":
        for m in re.finditer(r"\b(?:require|require_once|include|include_once)\s*(?:\(\s*)?['\"]([^'\"]+)['\"]", content):
            _add(m.group(1))
        for m in re.finditer(r"^\s*use\s+([A-Za-z0-9_\\]+)\s*;", content, re.MULTILINE):
            _add(m.group(1).replace("\\", "."))
        return tokens

    if ext_norm in (".kt", ".java"):
        for m in re.finditer(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;?", content, re.MULTILINE):
            _add(m.group(1))
        return tokens

    if ext_norm == ".go":
        for m in re.finditer(r"^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?\"([^\"]+)\"", content, re.MULTILINE):
            _add(m.group(1))
        for blk in re.finditer(r"import\s*\(([^)]*)\)", content, re.DOTALL):
            for qm in re.finditer(r"\"([^\"]+)\"", blk.group(1)):
                _add(qm.group(1))
        return tokens

    if ext_norm == ".rs":
        for m in re.finditer(r"^\s*(?:pub\s+)?use\s+([A-Za-z0-9_:]+)", content, re.MULTILINE):
            _add(m.group(1))
        for m in re.finditer(r"^\s*(?:pub\s+)?mod\s+([A-Za-z0-9_]+)\s*;", content, re.MULTILINE):
            _add(m.group(1))
        return tokens

    if ext_norm in (".c", ".cpp", ".h", ".hpp"):
        for m in re.finditer(r"^\s*#include\s+[\"<]([^\">]+)[\">]", content, re.MULTILINE):
            _add(m.group(1))
        return tokens

    return tokens


def _resolve_import_to_workspace(imp, target_dir, rel_lower_map, noext_lower_map):
    """Resolves an import token to a workspace relative file path if local, else None."""
    if not imp:
        return None
    raw = imp.strip()

    # Relative path imports (./foo, ../bar, dir/file.php)
    if raw.startswith("./") or raw.startswith("../") or "/" in raw:
        norm_cand = os.path.normpath(os.path.join(target_dir, raw) if raw.startswith(".") else raw).replace("\\", "/").lstrip("./")
        candidates = [norm_cand]
        if "." not in os.path.basename(norm_cand):
            for ce in (".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".kt", ".java", ".go", ".rs"):
                candidates.append(norm_cand + ce)
            candidates.append(norm_cand + "/__init__.py")
            candidates.append(norm_cand + "/index.js")
            candidates.append(norm_cand + "/index.ts")
        for cand in candidates:
            hit = rel_lower_map.get(cand.lower())
            if hit:
                return hit
        return None

    # Relative Python dot-prefixed imports (.helper, ..utils)
    if raw.startswith("."):
        dots = len(raw) - len(raw.lstrip("."))
        rem = raw.lstrip(".").replace(".", "/")
        base_dir = target_dir
        for _ in range(max(0, dots - 1)):
            base_dir = os.path.dirname(base_dir)
        cand_base = os.path.normpath(os.path.join(base_dir, rem) if rem else base_dir).replace("\\", "/").lstrip("./")
        for cand in (cand_base + ".py", cand_base + "/__init__.py"):
            hit = rel_lower_map.get(cand.lower())
            if hit:
                return hit
        return None

    # Rust crate::/self::/super:: or dotted package paths (Python/Java/Kotlin)
    mod_clean = raw
    if "::" in mod_clean:
        for pref in ("crate::", "self::", "super::"):
            if mod_clean.startswith(pref):
                mod_clean = mod_clean[len(pref):]
        mod_path = mod_clean.replace("::", "/")
    else:
        mod_path = mod_clean.rstrip(".*").replace(".", "/")

    mod_lower = mod_path.lower()
    if mod_lower in noext_lower_map:
        return noext_lower_map[mod_lower]
    if (mod_lower + "/__init__") in noext_lower_map:
        return noext_lower_map[mod_lower + "/__init__"]
    if "/" in mod_lower:
        for noext_k, rel_val in noext_lower_map.items():
            if noext_k.endswith("/" + mod_lower):
                return rel_val
    return None


def discover_real_dependency_graph(target_rel_path, content, ext, symbol_map, workspace_dir=None):
    """
    Discovers real local producer imports, external imports, and workspace consumer nodes
    for target_rel_path without relying on generic server placeholders.
    """
    root_dir = workspace_dir or SCRIPT_DIR
    norm_target = str(target_rel_path or "").replace("\\", "/").lstrip("/")
    while norm_target.startswith("./"):
        norm_target = norm_target[2:]

    ext_norm = (ext or "").lower()
    if ext_norm and not ext_norm.startswith("."):
        ext_norm = "." + ext_norm

    ws_files = []
    rel_lower_map = {}
    noext_lower_map = {}
    max_file_bytes = 512 * 1024

    if os.path.isdir(root_dir):
        for walk_root, dirs, files in os.walk(root_dir):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for fname in files:
                _, f_ext = os.path.splitext(fname.lower())
                if f_ext not in CODE_EXTENSIONS:
                    continue
                full_p = os.path.join(walk_root, fname)
                try:
                    if os.path.getsize(full_p) > max_file_bytes:
                        continue
                except OSError:
                    continue
                rel_p = os.path.relpath(full_p, root_dir).replace("\\", "/")
                rel_lower_map[rel_p.lower()] = rel_p
                noext = os.path.splitext(rel_p)[0].lower()
                noext_lower_map.setdefault(noext, rel_p)
                if rel_p != norm_target:
                    ws_files.append((rel_p, full_p, f_ext))

    target_dir = os.path.dirname(norm_target)
    raw_imports = _extract_import_tokens(content, ext_norm)
    local_producers = []
    local_seen = set()
    external_imports = []
    ext_seen = set()

    for imp in raw_imports:
        matched_rel = _resolve_import_to_workspace(imp, target_dir, rel_lower_map, noext_lower_map)
        if matched_rel and matched_rel != norm_target:
            if matched_rel not in local_seen:
                local_seen.add(matched_rel)
                local_producers.append(matched_rel)
        else:
            ext_name = imp.strip()
            if ext_name and ext_name not in ext_seen:
                ext_seen.add(ext_name)
                external_imports.append(ext_name)

    public_syms = []
    sym_seen = set()
    for item in (symbol_map or []):
        sname = item.get("name", "")
        if (
            len(sname) >= 4
            and not sname.startswith("_")
            and sname not in _GENERIC_SYMBOL_IGNORE
            and sname.lower() not in _GENERIC_SYMBOL_IGNORE
            and sname not in sym_seen
        ):
            sym_seen.add(sname)
            public_syms.append(sname)

    sym_patterns = []
    for sym in public_syms:
        esc = re.escape(sym)
        pat = re.compile(
            rf"(?:\b{esc}\s*\(|\.{esc}\b|->{esc}\b|::{esc}\b|\bnew\s+{esc}\b)"
        )
        sym_patterns.append((sym, pat))

    target_stem = os.path.splitext(os.path.basename(norm_target))[0]
    target_noext = os.path.splitext(norm_target)[0]
    target_mod_dot = target_noext.replace("/", ".")
    import_check_pat = None
    if len(target_stem) >= 3:
        esc_stem = re.escape(target_stem)
        esc_noext = re.escape(target_noext)
        esc_dot = re.escape(target_mod_dot)
        import_check_pat = re.compile(
            rf"(?:\b(?:import|from|use|require|require_once|include|include_once)\b[^\n]*(?:{esc_dot}|{esc_noext}|\b{esc_stem}\b)|['\"][^'\"]*(?:{esc_noext}|{esc_stem})(?:\.[A-Za-z0-9]+)?['\"])"
        )

    consumer_nodes = []
    for other_rel, full_p, _ in ws_files:
        try:
            with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                other_text = f.read()
        except Exception:
            continue

        called_syms = []
        called_seen = set()
        imports_target = False
        for raw_line in other_text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(_FULL_LINE_COMMENT_PREFIXES):
                continue
            if import_check_pat and not imports_target and import_check_pat.search(raw_line):
                imports_target = True
            for sym, pat in sym_patterns:
                if sym not in called_seen and pat.search(raw_line):
                    called_seen.add(sym)
                    called_syms.append(sym)

        if called_syms:
            consumer_nodes.append(f"{other_rel} (calls: {', '.join(called_syms[:4])})")
        elif imports_target:
            consumer_nodes.append(f"{other_rel} (imports: {target_stem})")

    return {
        "producer_nodes": local_producers or ([f"stdlib/imports: {', '.join(external_imports[:8])}"] if external_imports else ["standalone_module"]),
        "consumer_nodes": consumer_nodes or ["entry_point / direct_cli_or_mcp_caller"],
        "external_dependencies": ", ".join(external_imports[:12]) or "zero_external_dependencies",
        "local_producers": local_producers,
        "local_consumers": consumer_nodes,
    }


def surgical_read_slice(filepath, symbol=None, start_line=None, end_line=None, return_dict=False):
    """
    Reads ONLY the requested symbol or 1-based inclusive line range from a workspace file
    without loading the full file into context.
    """
    full_p, rel_p, err = _tx_resolve_and_validate(filepath)
    if err:
        if return_dict:
            return {"status": "ERROR", "message": err}
        print(err, file=sys.stderr)
        sys.exit(1)

    if not os.path.isfile(full_p):
        msg = f"[FAIL-CLOSED] Target file '{rel_p}' does not exist."
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    try:
        with open(full_p, "rb") as f:
            raw_bytes = f.read()
    except Exception as e:
        msg = f"[ERROR] Failed to read '{rel_p}': {e}"
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    file_sha = hashlib.sha256(raw_bytes).hexdigest()
    raw_text = raw_bytes.decode("utf-8", errors="ignore")
    lines = raw_text.splitlines()
    total_lines = len(lines)
    matched_symbol = symbol

    if symbol and start_line is None:
        _, ext = os.path.splitext(full_p)
        sym_map = extract_surgical_symbol_map(raw_text, ext)
        target_sym = None
        sym_lower = str(symbol).strip().lower()
        for item in sym_map:
            if item.get("name", "").lower() == sym_lower:
                target_sym = item
                break
        if not target_sym:
            avail = ", ".join(it["name"] for it in sym_map[:15])
            msg = f"[ERROR] Symbol '{symbol}' not found in '{rel_p}'. Available: {avail or 'none'}"
            if return_dict:
                return {"status": "ERROR", "message": msg}
            print(msg, file=sys.stderr)
            sys.exit(1)
        s_line = int(target_sym["start_line"])
        e_line = int(target_sym["end_line"])
        matched_symbol = target_sym["name"]
    elif start_line is not None:
        try:
            s_line = int(start_line)
            e_line = int(end_line) if end_line is not None else s_line
        except (TypeError, ValueError):
            msg = "[ERROR] start_line and end_line must be valid integers."
            if return_dict:
                return {"status": "ERROR", "message": msg}
            print(msg, file=sys.stderr)
            sys.exit(1)
    else:
        msg = "[ERROR] surgical_read_slice requires either symbol or start_line."
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    if total_lines == 0 or s_line < 1 or s_line > total_lines or e_line < s_line:
        msg = f"[ERROR] Invalid line range L{s_line}-L{e_line} for '{rel_p}' ({total_lines} total lines)."
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    e_line = min(e_line, total_lines)
    slice_lines = lines[s_line - 1 : e_line]
    numbered_lines = [f"{idx}: {ln}" for idx, ln in enumerate(slice_lines, s_line)]
    slice_text = "\n".join(slice_lines)
    slice_sha = hashlib.sha256(slice_text.encode("utf-8")).hexdigest()

    res = {
        "status": "OK",
        "target_file": rel_p,
        "symbol": matched_symbol,
        "start_line": s_line,
        "end_line": e_line,
        "total_file_lines": total_lines,
        "slice_sha256": slice_sha,
        "file_sha256": file_sha,
        "numbered_lines": numbered_lines,
        "raw_slice": slice_text,
    }
    if not return_dict:
        print(f"[SURGICAL SLICE] {rel_p} (L{s_line}-L{e_line} / {total_lines} | sha256:{slice_sha[:12]})")
        for nl in numbered_lines:
            print(nl)
    return res


def surgical_patch_range(filepath, start_line, end_line, replacement_content, return_dict=False):
    """
    Surgically patches 1-based inclusive line range start_line..end_line in filepath.
    Runs verify_code_mutation_integrity immediately and auto-reverts byte-for-byte on failure.
    """
    full_p, rel_p, err = _tx_resolve_and_validate(filepath)
    if err:
        if return_dict:
            return {"status": "ERROR", "message": err}
        print(err, file=sys.stderr)
        sys.exit(1)

    if not os.path.isfile(full_p):
        msg = f"[FAIL-CLOSED] Target file '{rel_p}' does not exist."
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    if replacement_content is None:
        msg = "[ERROR] replacement_content cannot be None."
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    try:
        s_line = int(start_line)
        e_line = int(end_line)
    except (TypeError, ValueError):
        msg = "[ERROR] start_line and end_line must be valid integers."
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    try:
        with open(full_p, "rb") as f:
            orig_bytes = f.read()
    except Exception as e:
        msg = f"[ERROR] Failed to read '{rel_p}': {e}"
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    before_sha = hashlib.sha256(orig_bytes).hexdigest()
    orig_text = orig_bytes.decode("utf-8", errors="ignore")
    orig_lines = orig_text.splitlines(keepends=True)

    if s_line < 1 or e_line < s_line or e_line > len(orig_lines):
        msg = f"[ERROR] Invalid patch line range L{s_line}-L{e_line} for '{rel_p}' ({len(orig_lines)} total lines)."
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    newline_seq = "\r\n" if b"\r\n" in orig_bytes else "\n"
    rep = str(replacement_content)
    if rep:
        rep = rep.replace("\r\n", "\n")
        if newline_seq == "\r\n":
            rep = rep.replace("\n", "\r\n")
        if orig_lines[e_line - 1].endswith(("\n", "\r\n")) and not rep.endswith(("\n", "\r\n")):
            rep += newline_seq

    new_text = "".join(orig_lines[: s_line - 1]) + rep + "".join(orig_lines[e_line:])
    new_bytes = new_text.encode("utf-8")

    try:
        with open(full_p, "wb") as f:
            f.write(new_bytes)
    except Exception as e:
        try:
            with open(full_p, "wb") as f:
                f.write(orig_bytes)
        except Exception:
            pass
        msg = f"[ERROR] Failed to write patched file '{rel_p}': {e}"
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    integ_res = verify_code_mutation_integrity(full_p, {"size_bytes": len(orig_bytes)})
    if not integ_res.get("passed"):
        with open(full_p, "wb") as f:
            f.write(orig_bytes)
        err_msg = integ_res.get("error", "[FAIL-CLOSED] Integrity check failed.")
        res = {
            "status": "SURGICAL_PATCH_REVERTED",
            "target_file": rel_p,
            "patched_range": f"L{s_line}-L{e_line}",
            "before_sha256": before_sha,
            "error": err_msg,
            "integrity": integ_res,
        }
        if return_dict:
            return res
        print(f"[SURGICAL_PATCH_REVERTED] {rel_p} L{s_line}-L{e_line}: {err_msg}", file=sys.stderr)
        sys.exit(1)

    after_sha = hashlib.sha256(new_bytes).hexdigest()
    res = {
        "status": "SURGICAL_PATCH_APPLIED",
        "target_file": rel_p,
        "patched_range": f"L{s_line}-L{e_line}",
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "integrity": integ_res,
    }
    if not return_dict:
        print(f"[SURGICAL_PATCH_APPLIED] {rel_p} L{s_line}-L{e_line} | {before_sha[:12]} -> {after_sha[:12]}")
    return res


def generate_symbol_map_markdown(files, return_dict=False):
    """
    Generates a compact O(1) Markdown symbol/line-range map for one or more workspace files.
    """
    file_list = _tx_normalize_files_arg(files)
    if not file_list:
        msg = "[ERROR] --map / sodo_symbol_map requires at least one file path."
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    md_sections = []
    maps = {}
    for fpath in file_list:
        full_p, rel_p, err = _tx_resolve_and_validate(fpath)
        if err:
            if return_dict:
                return {"status": "ERROR", "message": err}
            print(err, file=sys.stderr)
            sys.exit(1)
        if not os.path.isfile(full_p):
            msg = f"[FAIL-CLOSED] Target file '{rel_p}' does not exist."
            if return_dict:
                return {"status": "ERROR", "message": msg}
            print(msg, file=sys.stderr)
            sys.exit(1)
        try:
            with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                raw_text = f.read()
        except Exception as e:
            msg = f"[ERROR] Failed to read '{rel_p}': {e}"
            if return_dict:
                return {"status": "ERROR", "message": msg}
            print(msg, file=sys.stderr)
            sys.exit(1)

        _, ext = os.path.splitext(full_p)
        sym_map = extract_surgical_symbol_map(raw_text, ext)
        maps[rel_p] = sym_map
        md_sections.append(f"### {rel_p} ({len(sym_map)} symbols)")
        if sym_map:
            for item in sym_map:
                s_l = item.get("start_line", 1)
                e_l = item.get("end_line", s_l)
                kind = item.get("kind", "symbol")
                md_sections.append(f"- `{item.get('name', '')}` (L{s_l}-L{e_l}) [{kind}]")
        else:
            md_sections.append("- _(no indexed symbols)_")

    markdown = "\n".join(md_sections)
    if not return_dict:
        print(markdown)
    return {
        "status": "OK",
        "files_count": len(maps),
        "markdown": markdown,
        "maps": maps,
    }


_GENERIC_SYMBOL_IGNORE = {"main", "init", "run", "test", "setup", "teardown", "get", "set", "new"}
_FULL_LINE_COMMENT_PREFIXES = ("//", "#", "/*", "*", "--", ";;")


def scan_cross_link_references(removed_symbols, source_rel_path, tx_files_set, workspace_dir=None):
    """
    Scans workspace code files (<= 512KB) for live code references to symbols removed from source_rel_path.
    Returns list of reference dicts with symbol, defined_in, referenced_in, line, snippet, and in_tx flag.
    """
    filtered_symbols = [
        s for s in (removed_symbols or [])
        if len(s) >= 3 and s not in _GENERIC_SYMBOL_IGNORE
    ]
    if not filtered_symbols:
        return []

    root_dir = workspace_dir or SCRIPT_DIR
    norm_source = str(source_rel_path or "").replace("\\", "/").lstrip("/")
    while norm_source.startswith("./"):
        norm_source = norm_source[2:]

    norm_tx_set = set()
    for p in (tx_files_set or set()):
        np = str(p).replace("\\", "/").lstrip("/")
        while np.startswith("./"):
            np = np[2:]
        norm_tx_set.add(np)

    sym_patterns = []
    for sym in filtered_symbols:
        esc = re.escape(sym)
        pat = re.compile(
            rf"(?:"
            rf"\b{esc}\s*\("
            rf"|\.{esc}\b"
            rf"|->{esc}\b"
            rf"|::{esc}\b"
            rf"|\bnew\s+{esc}\b"
            rf"|\b(?:extends|implements)\s+{esc}\b"
            rf"|\bimport\b[^\n]*\b{esc}\b"
            rf"|\bfrom\b[^\n]*\bimport\b[^\n]*\b{esc}\b"
            rf")"
        )
        sym_patterns.append((sym, pat))

    matches = []
    max_file_bytes = 512 * 1024

    for walk_root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for fname in files:
            _, ext = os.path.splitext(fname.lower())
            if ext not in CODE_EXTENSIONS:
                continue
            full_p = os.path.join(walk_root, fname)
            try:
                if os.path.getsize(full_p) > max_file_bytes:
                    continue
            except OSError:
                continue

            other_rel = os.path.relpath(full_p, root_dir).replace("\\", "/")
            if other_rel == norm_source:
                continue

            try:
                with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                    text = f.read()
            except Exception:
                continue

            for lineno, raw_line in enumerate(text.splitlines(), 1):
                stripped = raw_line.strip()
                if not stripped or stripped.startswith(_FULL_LINE_COMMENT_PREFIXES):
                    continue
                for sym, pat in sym_patterns:
                    if pat.search(raw_line):
                        matches.append({
                            "symbol": sym,
                            "defined_in": norm_source,
                            "referenced_in": other_rel,
                            "line": lineno,
                            "snippet": normalize_to_ascii(stripped[:160]),
                            "in_tx": (other_rel in norm_tx_set),
                        })

    return matches


_STRIP_QUOTED_RE = re.compile(r"(['\"])(?:\\.|(?!\1).)*\1")
_COMMENT_START_RE = re.compile(r"(?:^\s*(?://|#|/\*|\*|--|;;)|\s(?://|#|/\*|--|;;))")
_LAZY_PLACEHOLDER_RE = re.compile(
    r"(?:rest\s+of\s+(?:the\s+)?code"
    r"|existing\s+(?:code|implementation)\s+(?:here|unchanged|\.\.\.)"
    r"|(?:code|implementation|methods?|functions?|logic)\s+remains?\s+unchanged"
    r"|remaining\s+code\s+unchanged"
    r"|omitted\s+for\s+brevity"
    r"|(?:lines?|methods?|functions?|code)\s+omitted"
    r"|todo:\s*implement\s+rest)",
    re.IGNORECASE,
)


def _py_collect_target_names(target_node, out_set):
    """Collects variable names bound by an assignment, for, with, or comprehension target."""
    if target_node is None:
        return
    if isinstance(target_node, ast.Name):
        out_set.add(target_node.id)
    elif isinstance(target_node, (ast.Tuple, ast.List)):
        for elt in target_node.elts:
            _py_collect_target_names(elt, out_set)
    elif isinstance(target_node, ast.Starred):
        _py_collect_target_names(target_node.value, out_set)


def _py_collect_scope_bindings(body_nodes):
    """Collects names bound in the current function/class scope without descending into nested scopes."""
    bound = set()
    stack = list(body_nodes)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(cur.name)
            continue
        if isinstance(cur, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Lambda)):
            continue
        if isinstance(cur, ast.Assign):
            for t in cur.targets:
                _py_collect_target_names(t, bound)
        elif isinstance(cur, ast.AugAssign):
            _py_collect_target_names(cur.target, bound)
        elif isinstance(cur, ast.AnnAssign):
            _py_collect_target_names(cur.target, bound)
        elif isinstance(cur, (ast.For, ast.AsyncFor)):
            _py_collect_target_names(cur.target, bound)
        elif isinstance(cur, (ast.With, ast.AsyncWith)):
            for item in cur.items:
                _py_collect_target_names(item.optional_vars, bound)
        elif isinstance(cur, ast.ExceptHandler) and cur.name:
            bound.add(cur.name)
        elif isinstance(cur, (ast.Import, ast.ImportFrom)):
            for alias in cur.names:
                bound.add(alias.asname if alias.asname else alias.name.split(".")[0])
        elif isinstance(cur, ast.NamedExpr):
            _py_collect_target_names(cur.target, bound)
        stack.extend(ast.iter_child_nodes(cur))
    return bound


def detect_phantom_call_hallucinations(content, ext):
    """
    Validates same-file Python function calls against local definitions for unknown kwargs,
    excess positional args, missing required args, and hallucinated return-dict subscript keys.
    """
    if not content:
        return {"passed": True, "violations": [], "error": None}
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="ignore")

    ext_norm = (ext or "").lower()
    if ext_norm and not ext_norm.startswith("."):
        ext_norm = "." + ext_norm
    if ext_norm != ".py":
        return {"passed": True, "violations": [], "error": None}

    try:
        tree = _parse_python_ast_cached(content)
    except SyntaxError:
        return {"passed": True, "violations": [], "error": None}

    # Build top-level function table; skip decorated, duplicate, or reassigned names
    func_counts = {}
    reassigned_top = set()
    raw_funcs = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_counts[node.name] = func_counts.get(node.name, 0) + 1
            if not node.decorator_list:
                raw_funcs[node.name] = node
            else:
                reassigned_top.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                _py_collect_target_names(t, reassigned_top)
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            _py_collect_target_names(node.target, reassigned_top)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                reassigned_top.add(alias.asname if alias.asname else alias.name.split(".")[0])
        elif isinstance(node, ast.ClassDef):
            reassigned_top.add(node.name)

    func_table = {}
    for fname, fnode in raw_funcs.items():
        if func_counts.get(fname, 0) == 1 and fname not in reassigned_top:
            meta = _py_extract_func_meta(fnode)
            func_table[fname] = {
                "params": meta["params"],
                "min_args": meta["required_count"],
                "max_positional": meta["max_positional"],
                "allowed_kwargs": meta["allowed_kwargs"],
                "required_kwonly": meta["required_kwonly"],
                "return_keys": meta["return_keys"],
                "only_returns_dict": meta["only_returns_dict"],
            }

    if not func_table:
        return {"passed": True, "violations": [], "error": None}

    violations = []

    def _check_call(call_node, shadowed):
        if isinstance(call_node.func, ast.Name):
            fname = call_node.func.id
            if fname in func_table and fname not in shadowed:
                spec = func_table[fname]
                has_starred = any(isinstance(a, ast.Starred) for a in call_node.args)
                has_kw_unpack = any(k.arg is None for k in call_node.keywords)
                if not has_starred and not has_kw_unpack:
                    allowed_kw = spec["allowed_kwargs"]
                    if allowed_kw is not None:
                        for kw in call_node.keywords:
                            if kw.arg not in allowed_kw:
                                violations.append(
                                    f"Phantom keyword argument '{kw.arg}=' in call to '{fname}()' at line {call_node.lineno} (valid params: {sorted(allowed_kw)})"
                                )
                    pos_cnt = len(call_node.args)
                    max_pos = spec["max_positional"]
                    if max_pos is not None and pos_cnt > max_pos:
                        violations.append(
                            f"Too many positional arguments ({pos_cnt} > {max_pos}) in call to '{fname}()' at line {call_node.lineno}"
                        )
                    provided_names = set(spec["params"][:pos_cnt]) | {
                        k.arg for k in call_node.keywords if k.arg
                    }
                    required_names = set(spec["params"][:spec["min_args"]]) | spec["required_kwonly"]
                    if not required_names.issubset(provided_names):
                        violations.append(
                            f"Missing required argument(s) {sorted(required_names - provided_names)} in call to '{fname}()' at line {call_node.lineno}"
                        )

    def _check_subscript(sub_node, shadowed):
        if isinstance(sub_node.value, ast.Call) and isinstance(sub_node.value.func, ast.Name):
            fname = sub_node.value.func.id
            if fname in func_table and fname not in shadowed:
                spec = func_table[fname]
                if spec["only_returns_dict"] and spec["return_keys"]:
                    slice_node = sub_node.slice
                    if hasattr(ast, "Index") and isinstance(slice_node, ast.Index):
                        slice_node = slice_node.value
                    if isinstance(slice_node, ast.Constant) and isinstance(slice_node.value, str):
                        k_str = slice_node.value
                        if k_str not in spec["return_keys"]:
                            violations.append(
                                f"Hallucinated return dict key ['{k_str}'] on '{fname}()' at line {sub_node.lineno} (actual keys: {spec['return_keys']})"
                            )

    def _visit(node, shadowed):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                _visit(dec, shadowed)
            for d in node.args.defaults:
                _visit(d, shadowed)
            for d in node.args.kw_defaults:
                if d is not None:
                    _visit(d, shadowed)
            arg_names = (
                [a.arg for a in getattr(node.args, "posonlyargs", [])]
                + [a.arg for a in node.args.args]
                + ([node.args.vararg.arg] if node.args.vararg else [])
                + [a.arg for a in node.args.kwonlyargs]
                + ([node.args.kwarg.arg] if node.args.kwarg else [])
            )
            inner_shadowed = shadowed | set(arg_names) | _py_collect_scope_bindings(node.body)
            for stmt in node.body:
                _visit(stmt, inner_shadowed)
            return
        if isinstance(node, ast.ClassDef):
            for dec in node.decorator_list:
                _visit(dec, shadowed)
            for base in node.bases:
                _visit(base, shadowed)
            for kw in node.keywords:
                _visit(kw, shadowed)
            class_bindings = _py_collect_scope_bindings(node.body)
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    # Class scope is not inherited by methods in Python
                    _visit(stmt, shadowed)
                else:
                    _visit(stmt, shadowed | class_bindings)
            return
        if isinstance(node, ast.Lambda):
            for d in node.args.defaults:
                _visit(d, shadowed)
            for d in node.args.kw_defaults:
                if d is not None:
                    _visit(d, shadowed)
            arg_names = (
                [a.arg for a in getattr(node.args, "posonlyargs", [])]
                + [a.arg for a in node.args.args]
                + ([node.args.vararg.arg] if node.args.vararg else [])
                + [a.arg for a in node.args.kwonlyargs]
                + ([node.args.kwarg.arg] if node.args.kwarg else [])
            )
            _visit(node.body, shadowed | set(arg_names))
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            comp_shadowed = set(shadowed)
            for idx, gen in enumerate(node.generators):
                iter_scope = shadowed if idx == 0 else frozenset(comp_shadowed)
                _visit(gen.iter, iter_scope)
                _py_collect_target_names(gen.target, comp_shadowed)
                for if_clause in gen.ifs:
                    _visit(if_clause, frozenset(comp_shadowed))
            frozen_comp = frozenset(comp_shadowed)
            if isinstance(node, ast.DictComp):
                _visit(node.key, frozen_comp)
                _visit(node.value, frozen_comp)
            else:
                _visit(node.elt, frozen_comp)
            return
        if isinstance(node, ast.Call):
            _check_call(node, shadowed)
        elif isinstance(node, ast.Subscript):
            _check_subscript(node, shadowed)
        for child in ast.iter_child_nodes(node):
            _visit(child, shadowed)

    _visit(tree, frozenset())

    return {
        "passed": len(violations) == 0,
        "violations": violations,
        "error": "[FAIL-CLOSED] " + violations[0] if violations else None,
    }


def _split_top_level_params(param_blob):
    """Splits a function parameter string on top-level commas outside brackets/quotes."""
    parts = []
    cur = []
    depth = 0
    in_str = None
    escaped = False
    for ch in param_blob:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if in_str:
            cur.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            cur.append(ch)
        elif ch in "([{<":
            depth += 1
            cur.append(ch)
        elif ch in ")]}>":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_public_func_sigs(content, ext_norm):
    """Extracts public function signature descriptors for signature drift verification."""
    sigs = {}
    if ext_norm == ".py":
        try:
            tree = _parse_python_ast_cached(content)
        except SyntaxError:
            return None
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
                meta = _py_extract_func_meta(node)
                posonly = [a.arg for a in getattr(node.args, "posonlyargs", [])]
                reg = [a.arg for a in node.args.args]
                kwonly = [a.arg for a in node.args.kwonlyargs]
                sig_parts = list(posonly)
                if posonly:
                    sig_parts.append("/")
                sig_parts.extend(reg)
                if node.args.vararg:
                    sig_parts.append(f"*{node.args.vararg.arg}")
                elif kwonly:
                    sig_parts.append("*")
                sig_parts.extend(kwonly)
                if node.args.kwarg:
                    sig_parts.append(f"**{node.args.kwarg.arg}")
                sigs[node.name] = {
                    "named_params": set(meta["params"]) | set(meta["kwonly_names"]),
                    "required_count": meta["required_count"],
                    "required_kwonly": meta["required_kwonly"],
                    "has_kwarg": meta["has_kwarg"],
                    "sig_str": ", ".join(sig_parts),
                }
        return sigs

    if ext_norm in _BRACE_SURGICAL_EXTS:
        sym_map = extract_surgical_symbol_map(content, ext_norm)
        lines = content.splitlines()
        for item in sym_map:
            if item.get("kind") != "function":
                continue
            name = item.get("name", "")
            if not name or name.startswith("_"):
                continue
            s_line = item.get("start_line", 1)
            e_line = min(len(lines), s_line + 4)
            decl_chunk = " ".join(lines[s_line - 1:e_line])
            paren_idx = decl_chunk.find("(")
            if paren_idx == -1:
                continue
            prefix = decl_chunk[:paren_idx]
            if re.search(r"\b(?:private|protected|internal)\b", prefix):
                continue
            depth = 0
            end_paren = -1
            for idx in range(paren_idx, len(decl_chunk)):
                ch = decl_chunk[idx]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        end_paren = idx
                        break
            if end_paren == -1:
                continue
            raw_blob = decl_chunk[paren_idx + 1:end_paren].strip()
            raw_parts = _split_top_level_params(raw_blob) if raw_blob and raw_blob != "void" else []
            named_params = set()
            req_count = 0
            has_rest = False
            for p in raw_parts:
                if p.startswith("...") or p.endswith("..."):
                    has_rest = True
                lhs = p.split("=", 1)[0].strip()
                has_default = "=" in p or "?" in lhs.split(":", 1)[0]
                if not has_default and not p.startswith("..."):
                    req_count += 1
                if ":" in lhs:
                    ident_part = lhs.split(":", 1)[0].strip()
                else:
                    ident_part = lhs
                m_id = re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", ident_part)
                if m_id:
                    named_params.add(m_id[-1].lstrip("$"))
            sigs[name] = {
                "named_params": named_params,
                "required_count": req_count,
                "required_kwonly": set(),
                "has_kwarg": has_rest,
                "sig_str": raw_blob,
            }
        return sigs

    return None


def verify_signature_drift_lock(before_content, after_content, ext, allow_drift=False):
    """
    Detects unsolicited breaking signature drift (renamed/removed parameters without **kwargs
    or increased required argument counts) on public functions existing in both before and after.
    Supports before_content as either a compact sig_baseline dict or raw source string.
    """
    if allow_drift or not before_content or not after_content:
        return {"passed": True, "drifts": []}

    if isinstance(after_content, bytes):
        after_content = after_content.decode("utf-8", errors="ignore")

    ext_norm = (ext or "").lower()
    if ext_norm and not ext_norm.startswith("."):
        ext_norm = "." + ext_norm

    if isinstance(before_content, dict):
        before_sigs = {}
        for fname, info in before_content.items():
            if not isinstance(info, dict):
                continue
            before_sigs[fname] = {
                "named_params": set(info.get("named_params") or []),
                "required_count": int(info.get("required_count", 0)),
                "required_kwonly": set(info.get("required_kwonly") or []),
                "has_kwarg": bool(info.get("has_kwarg", False)),
                "sig_str": info.get("sig_str", ""),
            }
    else:
        if isinstance(before_content, bytes):
            before_content = before_content.decode("utf-8", errors="ignore")
        before_sigs = _extract_public_func_sigs(before_content, ext_norm)

    after_sigs = _extract_public_func_sigs(after_content, ext_norm)
    if not before_sigs or after_sigs is None:
        return {"passed": True, "drifts": []}

    drifts = []
    for fname, b_sig in before_sigs.items():
        if fname not in after_sigs:
            continue
        a_sig = after_sigs[fname]
        missing_params = b_sig["named_params"] - a_sig["named_params"]
        param_removed_or_renamed = bool(missing_params) and not a_sig["has_kwarg"]
        req_increased = (
            a_sig["required_count"] > b_sig["required_count"]
            or not b_sig["required_kwonly"].issuperset(a_sig["required_kwonly"])
        )
        if param_removed_or_renamed or req_increased:
            drifts.append(
                f"Unsolicited breaking signature drift on '{fname}()': before=({b_sig['sig_str']}) -> after=({a_sig['sig_str']})"
            )

    return {
        "passed": len(drifts) == 0,
        "drifts": drifts,
        "error": "[FAIL-CLOSED] " + drifts[0] if drifts else None,
    }


def _strip_c_comments_for_scan(lines):
    """Yields (lineno, code_without_comments) for C/Kotlin/Gradle-family lines."""
    in_block = False
    for lineno, line in enumerate(lines, 1):
        out = []
        i = 0
        n = len(line)
        in_str = None
        escaped = False
        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    i += 2
                    continue
                i += 1
                continue
            if in_str:
                out.append(ch)
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block = True
                i += 2
                continue
            if ch in ('"', "'"):
                in_str = ch
                out.append(ch)
                i += 1
                continue
            out.append(ch)
            i += 1
        yield lineno, "".join(out)


def check_static_invariants_and_traps(real_path, content, ext, workspace_dir=None):
    """
    <5ms Static Invariants & Compiler/Cache Trap Engine.
    Enforces universal Kotlin/Gradle traps and project-local .sodonetwork/invariants.json REG-* rules.
    """
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="ignore")
    content = content or ""

    ext_norm = (ext or "").lower()
    if ext_norm and not ext_norm.startswith("."):
        ext_norm = "." + ext_norm

    root_dir = workspace_dir or SCRIPT_DIR
    basename = os.path.basename(real_path) if real_path else ""
    try:
        rel_path = os.path.relpath(os.path.realpath(real_path), os.path.realpath(root_dir)).replace("\\", "/") if real_path else basename
    except ValueError:
        rel_path = basename

    violations = []
    checked_count = 0
    lines = content.splitlines()

    # Universal trap a) Kotlin (.kt)
    if ext_norm == ".kt":
        checked_count += 2
        brace_depth = 0
        paren_depth = 0
        block_stack = []
        pending_kind = None
        saw_fun_paren = False
        pending_volatile_line = None
        focus_cancel_found = False

        for lineno, code_line in _strip_c_comments_for_scan(lines):
            if "FocusRequester.Cancel" in code_line:
                focus_cancel_found = True

            # Strip string contents for structural token scanning
            clean_tok = _STRIP_QUOTED_RE.sub('""', code_line)
            stripped = clean_tok.strip()

            in_fun_directly = bool(block_stack and block_stack[-1][0] == "fun")
            if pending_volatile_line is not None:
                if in_fun_directly and re.search(r"\bvar\b", stripped):
                    violations.append(
                        f"[FAIL-CLOSED] Kotlin compile trap: local @Volatile inside function at line {pending_volatile_line}"
                    )
                    pending_volatile_line = None
                elif stripped and not stripped.startswith("@"):
                    pending_volatile_line = None

            if "@Volatile" in clean_tok:
                if in_fun_directly and re.search(r"\bvar\b", stripped):
                    violations.append(
                        f"[FAIL-CLOSED] Kotlin compile trap: local @Volatile inside function at line {lineno}"
                    )
                elif in_fun_directly:
                    pending_volatile_line = lineno

            if re.search(r"\bfun\b", clean_tok):
                pending_kind = "fun"
                saw_fun_paren = False
            elif re.search(r"\b(?:class|interface|object)\b", clean_tok):
                pending_kind = "type"
                saw_fun_paren = False

            for idx_c, ch in enumerate(clean_tok):
                if ch == "(":
                    paren_depth += 1
                    if pending_kind == "fun":
                        saw_fun_paren = True
                elif ch == ")":
                    paren_depth = max(0, paren_depth - 1)
                elif ch == "=" and pending_kind == "fun" and saw_fun_paren and paren_depth == 0:
                    prev_c = clean_tok[idx_c - 1] if idx_c > 0 else ""
                    next_c = clean_tok[idx_c + 1] if idx_c + 1 < len(clean_tok) else ""
                    if prev_c not in ("=", "!", "<", ">") and next_c != "=":
                        if "{" not in clean_tok[idx_c + 1:]:
                            pending_kind = None
                            saw_fun_paren = False
                elif ch == "{":
                    if pending_kind:
                        block_stack.append((pending_kind, brace_depth))
                        pending_kind = None
                        saw_fun_paren = False
                    brace_depth += 1
                elif ch == "}":
                    brace_depth = max(0, brace_depth - 1)
                    while block_stack and block_stack[-1][1] >= brace_depth:
                        block_stack.pop()

        if focus_cancel_found and "ExperimentalComposeUiApi" not in content:
            violations.append(
                "[FAIL-CLOSED] Kotlin Compose trap: FocusRequester.Cancel requires @OptIn(ExperimentalComposeUiApi::class)"
            )

    # Universal trap b) Gradle build idempotency
    if basename in ("build.gradle", "build.gradle.kts"):
        checked_count += 1
        for _, code_line in _strip_c_comments_for_scan(lines):
            has_bad_date = (
                ("yyyyMMdd.HHmm" in code_line or "HH:mm" in code_line)
                and ("SimpleDateFormat" in code_line or "DateTimeFormatter" in code_line)
            )
            has_bad_ms = (
                "System.currentTimeMillis()" in code_line
                and ("buildConfigField" in code_line or "BUILD_NUMBER" in code_line)
            )
            if has_bad_date or has_bad_ms:
                violations.append(
                    "[FAIL-CLOSED] Non-idempotent build cache trap (REG-13): minute/ms timestamp invalidates KSP/R8 cache on every build; use stable yyyyMMdd"
                )
                break
    elif basename == "gradle.properties":
        checked_count += 1
        for line in lines:
            s_line = line.strip()
            if not s_line or s_line.startswith(("#", "!")):
                continue
            if re.match(r"^org\.gradle\.daemon\s*=\s*false\b", s_line):
                violations.append(
                    "[FAIL-CLOSED] Build cache trap: org.gradle.daemon=false disables persistent Gradle daemon"
                )
                break

    # Project-local declarative REG-* engine
    inv_file = os.path.join(root_dir, ".sodonetwork", "invariants.json")
    if os.path.isfile(inv_file):
        try:
            with open(inv_file, "r", encoding="utf-8", errors="ignore") as f:
                inv_data = json.load(f)
            rules = inv_data.get("invariants", []) if isinstance(inv_data, dict) else []
        except Exception:
            rules = []

        non_comment_lines = [
            ln for ln in lines
            if ln.strip() and not ln.strip().startswith(_FULL_LINE_COMMENT_PREFIXES)
        ]
        non_comment_text = "\n".join(non_comment_lines)

        for rule in rules:
            if not isinstance(rule, dict):
                continue
            glob_pat = rule.get("glob", "*")
            if not (fnmatch.fnmatch(rel_path, glob_pat) or fnmatch.fnmatch(basename, glob_pat)):
                continue
            checked_count += 1
            rule_id = rule.get("id", "REG-CUSTOM")
            reason = rule.get("reason", "Invariant violation")

            for sub in (rule.get("must_contain") or []):
                if sub and sub not in content:
                    violations.append(
                        f"[FAIL-CLOSED] Invariant {rule_id} failed in {rel_path}: missing '{sub}' ({reason})"
                    )
            for sub in (rule.get("must_not_contain") or []):
                if sub and sub in non_comment_text:
                    violations.append(
                        f"[FAIL-CLOSED] Invariant {rule_id} failed in {rel_path}: forbidden '{sub}' present ({reason})"
                    )
            for pat in (rule.get("must_not_regex") or []):
                if pat:
                    try:
                        if re.search(pat, non_comment_text, re.MULTILINE):
                            violations.append(
                                f"[FAIL-CLOSED] Invariant {rule_id} failed in {rel_path}: forbidden regex '{pat}' matched ({reason})"
                            )
                    except re.error:
                        pass
            req_if = rule.get("require_if_present")
            req_items = [req_if] if isinstance(req_if, dict) else ([x for x in req_if if isinstance(x, dict)] if isinstance(req_if, list) else [])
            for item in req_items:
                if_sub = item.get("if")
                then_sub = item.get("then")
                if if_sub and then_sub and (if_sub in non_comment_text) and (then_sub not in content):
                    violations.append(
                        f"[FAIL-CLOSED] Invariant {rule_id} failed in {rel_path}: '{if_sub}' requires '{then_sub}' ({reason})"
                    )

    return {
        "passed": len(violations) == 0,
        "violations": violations,
        "checked_rules": checked_count,
        "error": violations[0] if violations else None,
    }


_NEW_PARAM_SENSITIVE_SUBSTRINGS = (
    "tenant", "epoch", "status", "version", "scope", "role", "token",
    "active", "org_id", "workspace_id", "owner_id", "account", "auth",
    "policy", "permission",
)
_SIBLING_VERB_FAMILIES = (
    ("mutation", ("self_reset_", "admin_reset_", "change_", "reset_", "rotate_", "update_", "set_")),
    ("lifecycle", ("activate_", "deactivate_", "suspend_", "unsuspend_", "disable_", "enable_", "revoke_", "invalidate_")),
)
_GENERIC_METHOD_COLLISION_NAMES = frozenset({
    "get", "set", "update", "fetch", "run", "read", "write", "load", "save",
    "open", "close", "send", "post", "put", "delete", "patch", "pop", "push",
    "add", "remove", "clear", "copy", "items", "keys", "values", "format",
    "join", "split", "start", "stop", "init", "execute", "query", "commit",
    "rollback", "render", "parse", "check", "validate",
})
_SIBLING_BY_ACTOR_RE = re.compile(r"_by_[a-z0-9]+$")
_SQL_UPDATE_SET_RE = re.compile(
    r"\bUPDATE\s+[`\"\[\]]?[a-zA-Z_][a-zA-Z0-9_.]*[`\"\[\]]?\s+SET\s+(.+?)(?=\bWHERE\b|\bRETURNING\b|\bFROM\b|\bORDER\b|\bLIMIT\b|;|$)",
    re.IGNORECASE | re.DOTALL,
)
_SQL_SET_COL_RE = re.compile(
    r"(?:^|,)\s*(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*="
)


def _load_critical_state_params(workspace_dir=None):
    """Loads CRITICAL_STATE_PARAMS merged with optional .sodonetwork/invariants.json critical_call_params."""
    params = set(CRITICAL_STATE_PARAMS)
    root_dir = workspace_dir or SCRIPT_DIR
    inv_file = os.path.join(root_dir, ".sodonetwork", "invariants.json")
    if os.path.isfile(inv_file):
        try:
            with open(inv_file, "r", encoding="utf-8", errors="ignore") as f:
                inv_data = json.load(f)
            if isinstance(inv_data, dict):
                extra = inv_data.get("critical_call_params")
                if isinstance(extra, list):
                    for item in extra:
                        if isinstance(item, str) and item.strip():
                            params.add(item.strip())
        except Exception:
            pass
    return frozenset(params)


def _ast_default_repr(node):
    """Returns a compact string representation of an AST default value node."""
    if node is None:
        return "None"
    try:
        if hasattr(ast, "unparse"):
            return ast.unparse(node)
    except Exception:
        pass
    if isinstance(node, ast.Constant):
        return repr(node.value)
    return "<default>"


def _fn_has_decorator(fn_node, dec_name):
    """Returns True if fn_node carries a decorator matching dec_name (e.g. 'staticmethod')."""
    for dec in getattr(fn_node, "decorator_list", []) or []:
        if isinstance(dec, ast.Name) and dec.id == dec_name:
            return True
        if isinstance(dec, ast.Attribute) and dec.attr == dec_name:
            return True
    return False


def _is_test_py_path(rel_path):
    """Returns True if rel_path points to a unit/integration test file or directory."""
    norm = str(rel_path or "").replace("\\", "/").lower()
    base = os.path.basename(norm)
    if base.startswith("test_") or base.endswith("_test.py"):
        return True
    parts = [p for p in norm.split("/") if p]
    return any(p in ("test", "tests") for p in parts[:-1])


def _extract_enforced_defaulted_params(tree, critical_params, sig_baseline=None):
    """
    Collects public top-level functions and public class methods with defaulted parameters
    that match critical_params or represent sensitive newly added defaulted parameters.
    """
    enforced = {}
    has_baseline = isinstance(sig_baseline, dict)

    def _inspect_fn(fn_node, owner_class=None):
        fn_name = fn_node.name
        if not fn_name or fn_name.startswith("_"):
            return
        is_method = owner_class is not None
        is_static = is_method and _fn_has_decorator(fn_node, "staticmethod")
        is_classmethod = is_method and _fn_has_decorator(fn_node, "classmethod")
        posonly = list(getattr(fn_node.args, "posonlyargs", []))
        regular = list(fn_node.args.args)
        all_pos = posonly + regular
        defaults = list(fn_node.args.defaults)
        strip_self = bool(is_method and not is_static and len(all_pos) > 0)

        candidates = []
        if defaults:
            first_def_idx = len(all_pos) - len(defaults)
            for idx in range(max(0, first_def_idx), len(all_pos)):
                if strip_self and idx == 0:
                    continue
                arg_node = all_pos[idx]
                def_node = defaults[idx - first_def_idx]
                pos_idx = (idx - 1) if strip_self else idx
                candidates.append((arg_node.arg, pos_idx, _ast_default_repr(def_node)))

        for kw_node, kw_def in zip(fn_node.args.kwonlyargs, fn_node.args.kw_defaults):
            if kw_def is not None:
                candidates.append((kw_node.arg, None, _ast_default_repr(kw_def)))

        if not candidates:
            return

        before_named = None
        if not is_method and has_baseline and isinstance(sig_baseline.get(fn_name), dict):
            before_named = set(sig_baseline[fn_name].get("named_params") or [])

        for param_name, pos_idx, def_repr in candidates:
            is_critical = param_name in critical_params
            is_new_sensitive = (
                before_named is not None
                and param_name not in before_named
                and any(sub in param_name.lower() for sub in _NEW_PARAM_SENSITIVE_SUBSTRINGS)
            )
            if is_critical or is_new_sensitive:
                specs = enforced.setdefault(fn_name, [])
                if not any(
                    s["param"] == param_name
                    and s["pos_idx"] == pos_idx
                    and s["owner_class"] == owner_class
                    for s in specs
                ):
                    specs.append({
                        "param": param_name,
                        "pos_idx": pos_idx,
                        "default": def_repr,
                        "owner_class": owner_class,
                        "is_static": is_static,
                        "is_classmethod": is_classmethod,
                    })

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _inspect_fn(node, owner_class=None)
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _inspect_fn(sub, owner_class=node.name)

    return enforced


def _extract_consumer_import_context(tree_obj, target_stem):
    """Collects imported symbols, module aliases, and local var->ClassName bindings from consumer AST."""
    imported_names = set()
    imported_mod_aliases = set()
    imports_target_module = False
    var_class_map = {}

    for node in ast.walk(tree_obj):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod_tail = alias.name.split(".")[-1]
                as_name = alias.asname or mod_tail
                if target_stem and (mod_tail == target_stem or target_stem in alias.name.split(".")):
                    imports_target_module = True
                    imported_mod_aliases.add(as_name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            mod_parts = mod.split(".") if mod else []
            mod_matches = bool(target_stem and (mod == target_stem or target_stem in mod_parts))
            if mod_matches:
                imports_target_module = True
            for alias in node.names:
                if alias.name == "*":
                    if mod_matches:
                        imported_names.add("*")
                else:
                    if mod_matches or (target_stem and alias.name == target_stem):
                        imports_target_module = True
                        as_sym = alias.asname or alias.name
                        imported_names.add(as_sym)
                        imported_names.add(alias.name)
                        if target_stem and alias.name == target_stem:
                            imported_mod_aliases.add(as_sym)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            cls_name = None
            if isinstance(node.value.func, ast.Name):
                cls_name = node.value.func.id
            elif isinstance(node.value.func, ast.Attribute):
                cls_name = node.value.func.attr
            if cls_name and cls_name[:1].isupper():
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        var_class_map[tgt.id] = cls_name
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            ann = node.annotation
            if isinstance(ann, ast.Name) and ann.id[:1].isupper():
                var_class_map[node.target.id] = ann.id

    return {
        "imported_names": imported_names,
        "imported_mod_aliases": imported_mod_aliases,
        "imports_target_module": imports_target_module,
        "var_class_map": var_class_map,
    }


def _scan_ast_calls_for_omissions(tree_obj, rel_consumer, enforced_funcs, omissions, is_same_file=False, target_stem=""):
    """Inspects ast.Call nodes with receiver/import scoping to avoid cross-class false positives."""
    ctx = _extract_consumer_import_context(tree_obj, target_stem)
    checked = 0

    def _visit_scope(node, current_class=None):
        nonlocal checked
        if isinstance(node, ast.ClassDef):
            for child in node.body:
                _visit_scope(child, current_class=node.name)
            return

        if isinstance(node, ast.Call):
            is_name_call = isinstance(node.func, ast.Name)
            is_attr_call = isinstance(node.func, ast.Attribute)
            if is_name_call:
                callee = node.func.id
                recv_node = None
            elif is_attr_call:
                callee = node.func.attr
                recv_node = node.func.value
            else:
                callee = None
                recv_node = None

            specs = enforced_funcs.get(callee) if callee else None
            if specs:
                # Skip only non-empty **kwargs unpacking
                has_real_kw_unpack = any(
                    kw.arg is None and not (isinstance(kw.value, ast.Dict) and len(kw.value.keys) == 0)
                    for kw in node.keywords
                )
                if not has_real_kw_unpack:
                    has_star_arg = any(isinstance(a, ast.Starred) for a in node.args)
                    kw_names = {kw.arg for kw in node.keywords if kw.arg is not None}
                    arg_count = len(node.args)

                    recv_class = None
                    recv_is_class_obj = False
                    recv_is_mod_alias = False
                    if recv_node is not None:
                        if isinstance(recv_node, ast.Name):
                            if recv_node.id in ("self", "cls") and current_class:
                                recv_class = current_class
                            elif recv_node.id in ctx["var_class_map"]:
                                recv_class = ctx["var_class_map"][recv_node.id]
                            elif recv_node.id in ctx["imported_mod_aliases"]:
                                recv_is_mod_alias = True
                            elif recv_node.id[:1].isupper():
                                recv_class = recv_node.id
                                recv_is_class_obj = True
                        elif isinstance(recv_node, ast.Call):
                            if isinstance(recv_node.func, ast.Name) and recv_node.func.id[:1].isupper():
                                recv_class = recv_node.func.id
                            elif isinstance(recv_node.func, ast.Attribute) and recv_node.func.attr[:1].isupper():
                                recv_class = recv_node.func.attr

                    for spec in specs:
                        owner_cls = spec.get("owner_class")
                        if owner_cls is None:
                            # Top-level function: match direct Name call or module_alias.fn()
                            if is_attr_call and not recv_is_mod_alias:
                                continue
                            if not is_same_file and not (
                                ctx["imports_target_module"]
                                or callee in ctx["imported_names"]
                                or "*" in ctx["imported_names"]
                            ):
                                continue
                        else:
                            # Class method: never match bare Name() call
                            if is_name_call:
                                continue
                            # If receiver is resolved to a DIFFERENT class -> skip (prevents PublicRepo().fetch() FP)
                            if recv_class is not None and recv_class != owner_cls:
                                continue
                            # For common method names (fetch/update/get/run...), require confirmed receiver match
                            if callee in _GENERIC_METHOD_COLLISION_NAMES and recv_class != owner_cls:
                                continue
                            # In external consumer files, require either confirmed class receiver or target module/class import
                            if not is_same_file and recv_class != owner_cls and not (
                                ctx["imports_target_module"] or owner_cls in ctx["imported_names"]
                            ):
                                continue

                        checked += 1
                        pname = spec["param"]
                        pos_idx = spec["pos_idx"]
                        # Unbound Class.method(instance, ...) shifts positional index by +1 (skip @staticmethod/@classmethod)
                        if (
                            owner_cls is not None
                            and recv_is_class_obj
                            and not spec.get("is_static")
                            and not spec.get("is_classmethod")
                            and pos_idx is not None
                        ):
                            pos_idx = pos_idx + 1
                        passed_kw = pname in kw_names
                        passed_pos = (pos_idx is not None) and (arg_count > pos_idx or has_star_arg)
                        if not (passed_kw or passed_pos):
                            omissions.append({
                                "file": rel_consumer,
                                "line": getattr(node, "lineno", 1),
                                "function": f"{owner_cls}.{callee}" if owner_cls else callee,
                                "param": pname,
                                "default": spec["default"],
                            })

        for child in ast.iter_child_nodes(node):
            _visit_scope(child, current_class=current_class)

    _visit_scope(tree_obj, current_class=None)
    return checked


def verify_consumer_callsite_completeness(real_path, content, ext, preflight=None, workspace_dir=None):
    """
    Semantic AST Gate 1 (<3ms, 0% FPR):
    Ensures consumer callsites explicitly pass critical defaulted parameters (or newly added
    sensitive defaulted parameters) instead of silently relying on defaults.
    """
    if os.environ.get("SODO_ALLOW_CALLSITE_OMISSION") == "1":
        return {"passed": True, "omissions": [], "checked_calls": 0}

    ext_norm = (ext or "").lower()
    if ext_norm and not ext_norm.startswith("."):
        ext_norm = "." + ext_norm
    if ext_norm != ".py":
        return {"passed": True, "omissions": [], "checked_calls": 0}

    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="ignore")
    content = content or ""
    if not content.strip():
        return {"passed": True, "omissions": [], "checked_calls": 0}

    try:
        target_tree = _parse_python_ast_cached(content)
    except SyntaxError:
        return {"passed": True, "omissions": [], "checked_calls": 0}

    root_dir = workspace_dir or SCRIPT_DIR
    critical_params = _load_critical_state_params(root_dir)
    sig_baseline = preflight.get("sig_baseline") if isinstance(preflight, dict) else None
    enforced_funcs = _extract_enforced_defaulted_params(target_tree, critical_params, sig_baseline=sig_baseline)
    if not enforced_funcs:
        return {"passed": True, "omissions": [], "checked_calls": 0}

    try:
        rel_target = os.path.relpath(os.path.realpath(real_path), os.path.realpath(root_dir)).replace("\\", "/") if real_path else "<target>"
    except ValueError:
        rel_target = os.path.basename(real_path) if real_path else "<target>"
    real_target_abs = os.path.realpath(real_path) if real_path else None
    target_stem = os.path.splitext(os.path.basename(rel_target))[0] if real_path else ""

    fn_alt = "|".join(re.escape(fn_name) for fn_name in enforced_funcs)
    call_prefilter_re = re.compile(rf"\b(?:{fn_alt})\s*\(")

    omissions = []
    checked_calls = 0

    if not _is_test_py_path(rel_target) and call_prefilter_re.search(content):
        checked_calls += _scan_ast_calls_for_omissions(
            target_tree, rel_target, enforced_funcs, omissions, is_same_file=True, target_stem=target_stem
        )

    max_consumer_files = 40
    max_file_bytes = 512 * 1024
    scanned_consumers = 0

    if os.path.isdir(root_dir):
        for walk_root, dirs, files in os.walk(root_dir):
            if scanned_consumers >= max_consumer_files:
                break
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for fname in files:
                if scanned_consumers >= max_consumer_files:
                    break
                fname_lower = fname.lower()
                if not fname_lower.endswith(".py"):
                    continue
                full_p = os.path.join(walk_root, fname)
                if real_target_abs and os.path.realpath(full_p) == real_target_abs:
                    continue
                try:
                    rel_consumer = os.path.relpath(full_p, root_dir).replace("\\", "/")
                except ValueError:
                    rel_consumer = fname
                if _is_test_py_path(rel_consumer):
                    continue
                try:
                    if os.path.getsize(full_p) > max_file_bytes:
                        continue
                    with open(full_p, "r", encoding="utf-8", errors="ignore") as cf:
                        c_text = cf.read()
                except Exception:
                    continue

                if not call_prefilter_re.search(c_text):
                    continue

                scanned_consumers += 1
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore", SyntaxWarning)
                        c_tree = ast.parse(c_text)
                except SyntaxError:
                    continue
                checked_calls += _scan_ast_calls_for_omissions(
                    c_tree, rel_consumer, enforced_funcs, omissions, is_same_file=False, target_stem=target_stem
                )

    err_msg = None
    if omissions:
        first = omissions[0]
        err_msg = (
            f"[FAIL-CLOSED: CONSUMER_CALLSITE_OMISSION] {len(omissions)} callsite(s) omit critical "
            f"defaulted parameter(s) (first: {first['file']}:{first['line']} {first['function']}() "
            f"missing '{first['param']}'={first['default']}). Pass explicitly or set SODO_ALLOW_CALLSITE_OMISSION=1."
        )

    return {
        "passed": len(omissions) == 0,
        "omissions": omissions,
        "checked_calls": checked_calls,
        "error": err_msg,
    }


def _collect_mutated_target(target_node, mutated_keys):
    """Collects mutated attribute names and constant string subscript keys from an AST target."""
    if target_node is None:
        return
    if isinstance(target_node, ast.Attribute):
        mutated_keys.add(target_node.attr)
    elif isinstance(target_node, ast.Subscript):
        sl = target_node.slice
        if hasattr(ast, "Index") and isinstance(sl, ast.Index):
            sl = sl.value
        if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
            mutated_keys.add(sl.value)
    elif isinstance(target_node, (ast.Tuple, ast.List)):
        for elt in target_node.elts:
            _collect_mutated_target(elt, mutated_keys)


def _normalize_sibling_stem(fn_name):
    """Normalizes an action function name into (verb_family, stem), or None if not an action verb."""
    verb_family = None
    stem = fn_name
    for fam, prefixes in _SIBLING_VERB_FAMILIES:
        for prefix in prefixes:
            if stem.startswith(prefix):
                stem = stem[len(prefix):]
                verb_family = fam
                break
        if verb_family:
            break
    stripped_by = _SIBLING_BY_ACTOR_RE.sub("", stem)
    if stripped_by != stem:
        stem = stripped_by
        if not verb_family:
            verb_family = "mutation"
    if not verb_family or len(stem) < 4:
        return None
    return f"{verb_family}:{stem}"


def _analyze_sibling_fn(fn_node):
    """Extracts stub flag, mutated state keys, and direct call names from a function AST body."""
    is_stub = True
    for stmt in fn_node.body:
        if isinstance(stmt, (ast.Pass, ast.Raise)):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and (
            isinstance(stmt.value.value, str) or stmt.value.value is Ellipsis
        ):
            continue
        is_stub = False
        break

    mutated_keys = set()
    called_names = set()
    body_stmts = list(fn_node.body)
    # Skip leading docstring expression so comments/docstrings never trigger SQL pattern scans
    if (
        body_stmts
        and isinstance(body_stmts[0], ast.Expr)
        and isinstance(body_stmts[0].value, ast.Constant)
        and isinstance(body_stmts[0].value.value, str)
    ):
        body_stmts = body_stmts[1:]

    stack = list(body_stmts)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(cur, ast.Assign):
            for tgt in cur.targets:
                _collect_mutated_target(tgt, mutated_keys)
        elif isinstance(cur, ast.AugAssign):
            _collect_mutated_target(cur.target, mutated_keys)
        elif isinstance(cur, ast.AnnAssign) and cur.value is not None:
            _collect_mutated_target(cur.target, mutated_keys)
        elif isinstance(cur, ast.Call):
            if isinstance(cur.func, ast.Name):
                called_names.add(cur.func.id)
                if cur.func.id == "setattr" and len(cur.args) >= 2:
                    if isinstance(cur.args[1], ast.Constant) and isinstance(cur.args[1].value, str):
                        mutated_keys.add(cur.args[1].value)
            elif isinstance(cur.func, ast.Attribute):
                called_names.add(cur.func.attr)
                if cur.func.attr == "update":
                    if cur.args and isinstance(cur.args[0], ast.Dict):
                        for k_node in cur.args[0].keys:
                            if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                                mutated_keys.add(k_node.value)
                    for kw in cur.keywords:
                        if kw.arg:
                            mutated_keys.add(kw.arg)
        elif isinstance(cur, ast.Constant) and isinstance(cur.value, str):
            val = cur.value
            val_low = val.lower()
            if "update" in val_low and "set" in val_low and "=" in val:
                for m_seg in _SQL_UPDATE_SET_RE.finditer(val):
                    for col in _SQL_SET_COL_RE.findall(m_seg.group(1)):
                        mutated_keys.add(col)
        stack.extend(ast.iter_child_nodes(cur))

    return {
        "name": fn_node.name,
        "line": getattr(fn_node, "lineno", 1),
        "is_stub": is_stub,
        "mutated_keys": mutated_keys,
        "called_names": called_names,
    }


def _extract_sibling_groups(tree):
    """Groups action-verb sibling functions (>=2 per stem, len(stem)>=4) per module/class scope in O(top-level)."""
    scopes = [("<module>", [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))])]
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            methods = [n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            if methods:
                scopes.append((node.name, methods))
            for nested in node.body:
                if isinstance(nested, ast.ClassDef):
                    n_methods = [n for n in nested.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
                    if n_methods:
                        scopes.append((f"{node.name}.{nested.name}", n_methods))

    groups = []
    for scope_name, fn_nodes in scopes:
        by_stem = {}
        for fn_node in fn_nodes:
            stem = _normalize_sibling_stem(fn_node.name)
            if not stem:
                continue
            by_stem.setdefault(stem, []).append(fn_node)
        for stem, members in by_stem.items():
            if len(members) >= 2:
                groups.append((scope_name, stem, members))
    return groups


def verify_sibling_state_symmetry(real_path, content, ext, workspace_dir=None):
    """
    Semantic AST Gate 2 (<2ms, 0% FPR):
    Ensures sibling state-mutation methods/functions in the same scope and action family
    consistently update shared critical state keys (e.g., session_epoch, account_status).
    """
    if os.environ.get("SODO_ALLOW_SIBLING_ASYMMETRY") == "1":
        return {"passed": True, "asymmetries": []}

    ext_norm = (ext or "").lower()
    if ext_norm and not ext_norm.startswith("."):
        ext_norm = "." + ext_norm
    if ext_norm != ".py":
        return {"passed": True, "asymmetries": []}

    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="ignore")
    content = content or ""
    if not content.strip():
        return {"passed": True, "asymmetries": []}

    try:
        tree = _parse_python_ast_cached(content)
    except SyntaxError:
        return {"passed": True, "asymmetries": []}

    root_dir = workspace_dir or SCRIPT_DIR
    critical_params = _load_critical_state_params(root_dir)
    asymmetries = []

    for scope_name, stem, members in _extract_sibling_groups(tree):
        analyzed = [_analyze_sibling_fn(m) for m in members]
        critical_mutated = set()
        for fn_info in analyzed:
            critical_mutated.update(fn_info["mutated_keys"] & critical_params)
        if not critical_mutated:
            continue

        for ckey in sorted(critical_mutated):
            mutators = [f for f in analyzed if ckey in f["mutated_keys"]]
            mutator_names = {f["name"] for f in mutators}
            ref_name = mutators[0]["name"]
            for fn_info in analyzed:
                if fn_info["is_stub"] or len(fn_info["mutated_keys"]) == 0:
                    continue
                if ckey in fn_info["mutated_keys"]:
                    continue
                if fn_info["called_names"] & (mutator_names - {fn_info["name"]}):
                    continue
                asymmetries.append({
                    "scope": scope_name,
                    "family": stem,
                    "function": fn_info["name"],
                    "line": fn_info["line"],
                    "missing_key": ckey,
                    "reference_sibling": ref_name,
                })

    err_msg = None
    if asymmetries:
        first = asymmetries[0]
        err_msg = (
            f"[FAIL-CLOSED: SIBLING_STATE_ASYMMETRY] {len(asymmetries)} sibling state asymmetry(ies) "
            f"detected (first: {first['function']}() at line {first['line']} in family '{first['family']}' "
            f"omits critical state '{first['missing_key']}' mutated by '{first['reference_sibling']}()'). "
            f"Set SODO_ALLOW_SIBLING_ASYMMETRY=1 to override."
        )

    return {
        "passed": len(asymmetries) == 0,
        "asymmetries": asymmetries,
        "error": err_msg,
    }


def extract_file_feedback_entries(target_rel_path, workspace_dir=None):
    """
    Selectively extracts matching REG-* rules and open GAP-* entries from
    .sodonetwork/feedback_inventory.md or feedback_inventory.md for target_rel_path.
    """
    root_dir = workspace_dir or SCRIPT_DIR
    candidates = [
        os.path.join(root_dir, ".sodonetwork", "feedback_inventory.md"),
        os.path.join(root_dir, "feedback_inventory.md"),
    ]
    inv_path = next((p for p in candidates if os.path.isfile(p)), None)
    if not inv_path:
        return {"found": False, "reg_rules": [], "open_gaps": []}

    norm_rel = str(target_rel_path or "").replace("\\", "/").strip().lstrip("./").lower()
    basename = os.path.basename(norm_rel).lower()
    if not norm_rel and not basename:
        return {"found": True, "reg_rules": [], "open_gaps": []}

    try:
        with open(inv_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
    except Exception:
        return {"found": False, "reg_rules": [], "open_gaps": []}

    def _split_md_row(row_str):
        inner = row_str.strip()
        if inner.startswith("|"):
            inner = inner[1:]
        if inner.endswith("|"):
            inner = inner[:-1]
        return [c.strip() for c in inner.split("|")]

    reg_rules = []
    open_gaps = []
    col_map = None

    for idx, line in enumerate(lines):
        s_line = line.strip()
        if not (s_line.startswith("|") and "|" in s_line[1:]):
            col_map = None
            continue

        cells = _split_md_row(s_line)
        if not cells:
            continue

        # Detect table separator row (|---|---|) and map previous header row
        if all(re.match(r"^:?-{2,}:?$", c.replace(" ", "")) for c in cells if c):
            if idx > 0 and lines[idx - 1].strip().startswith("|"):
                headers = _split_md_row(lines[idx - 1])
                col_map = {"id": None, "file": None, "rule": None, "area": None, "risk": None, "status": None}
                for ci, h in enumerate(headers):
                    hn = normalize_to_ascii(h).lower().strip()
                    if col_map["id"] is None and re.search(r"\b(?:id|kod|code)\b", hn):
                        col_map["id"] = ci
                    elif any(k in hn for k in ("file", "dosya", "path", "target", "hedef", "modul", "module")):
                        col_map["file"] = ci
                    elif any(k in hn for k in ("rule", "kural", "invariant", "ozet", "summary", "aciklama", "desc")):
                        col_map["rule"] = ci
                    elif any(k in hn for k in ("area", "alan", "konu", "baslik", "title", "scope", "kapsam")):
                        col_map["area"] = ci
                    elif any(k in hn for k in ("risk", "etki", "impact", "detail", "detay")):
                        col_map["risk"] = ci
                    elif any(k in hn for k in ("status", "durum", "state", "hal")):
                        col_map["status"] = ci
            continue

        # Skip header row if followed by separator
        if idx + 1 < len(lines):
            nxt_s = lines[idx + 1].strip()
            if nxt_s.startswith("|"):
                nxt_cells = _split_md_row(nxt_s)
                if nxt_cells and all(re.match(r"^:?-{2,}:?$", c.replace(" ", "")) for c in nxt_cells if c):
                    continue

        id_idx = col_map["id"] if (col_map and col_map["id"] is not None) else 0
        if id_idx >= len(cells):
            continue
        row_id = cells[id_idx].strip("`* \t")
        row_id_upper = row_id.upper()
        if not (row_id_upper.startswith("REG-") or row_id_upper.startswith("GAP-")):
            continue

        file_idx = col_map["file"] if col_map else None
        if file_idx is not None and file_idx < len(cells):
            file_col_lower = cells[file_idx].lower()
        else:
            file_col_lower = " ".join(cells[1:]).lower()

        if not ((basename and basename in file_col_lower) or (norm_rel and norm_rel in file_col_lower)):
            continue

        if row_id_upper.startswith("REG-"):
            r_idx = col_map["rule"] if (col_map and col_map["rule"] is not None) else (col_map["area"] if (col_map and col_map["area"] is not None) else (1 if len(cells) > 1 else 0))
            rule_col = cells[r_idx] if r_idx < len(cells) else ""
            if not rule_col and len(cells) > 2:
                rule_col = cells[2]
            reg_rules.append(f"{row_id}: {rule_col.strip()}")
        elif row_id_upper.startswith("GAP-"):
            st_idx = col_map["status"] if (col_map and col_map["status"] is not None) else (len(cells) - 1)
            status_raw = cells[st_idx] if st_idx < len(cells) else ""
            status_norm = normalize_to_ascii(status_raw).upper()
            if ("AÇIK" in status_raw.upper()) or ("ACIK" in status_norm) or ("OPEN" in status_norm):
                a_idx = col_map["area"] if (col_map and col_map["area"] is not None) else (1 if len(cells) > 1 else 0)
                rk_idx = col_map["risk"] if (col_map and col_map["risk"] is not None) else (col_map["rule"] if (col_map and col_map["rule"] is not None) else (2 if len(cells) > 2 else a_idx))
                area_col = cells[a_idx].strip() if a_idx < len(cells) else ""
                risk_col = cells[rk_idx].strip() if rk_idx < len(cells) else ""
                open_gaps.append(f"{row_id}: {area_col} ({risk_col[:120]})")

    return {"found": True, "reg_rules": reg_rules, "open_gaps": open_gaps}


def verify_code_mutation_integrity(real_path, preflight):
    """
    Implement initial code mutation integrity guard, anti-truncation, structural balance, and destructive shrink protection.
    Directly catches the accuracy and safety of the initial code change without burdening the IDE:
    1. Anti-truncation detection: Rejects lazy LLM placeholder comments (full-line or inline trailing
       comments such as omitted-for-brevity, methods remain unchanged, or rest of code) without
       triggering false positives on quoted string literals.
    2. Structural balance check: Validates Python AST, JSON validity, and C/brace-family block balance.
    3. Destructive shrink protection: Rejects accidental deletion of existing functions/classes.
    """
    if not real_path or not os.path.exists(real_path):
        return {"passed": False, "error": f"[FAIL-CLOSED] Target file '{real_path}' does not exist on disk."}

    try:
        with open(real_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception as e:
        return {"passed": False, "error": f"[FAIL-CLOSED] Failed to read target file '{real_path}': {e}"}

    if len(content.strip()) == 0:
        return {"passed": False, "error": f"[FAIL-CLOSED] Target file '{real_path}' was wiped empty by the agent!"}

    # 1. Anti-truncation & Lazy Placeholder Detection (full-line & inline trailing comments without false positives):
    for idx, line in enumerate(content.splitlines(), 1):
        stripped_code = _STRIP_QUOTED_RE.sub("", line).strip()
        if not stripped_code:
            continue
        cmt_match = _COMMENT_START_RE.search(stripped_code)
        if cmt_match:
            comment_tail = stripped_code[cmt_match.start():]
            if _LAZY_PLACEHOLDER_RE.search(comment_tail):
                return {
                    "passed": False,
                    "error": f"[FAIL-CLOSED] Lazy LLM truncation detected at line {idx} ('{line.strip()}'). The agent deleted code and replaced it with placeholders!"
                }

    # 2. Structural Balance Check (AST / JSON / Brace-Depth):
    _, ext = os.path.splitext(real_path.lower())
    balance_res = check_structural_balance(content, ext)
    if not balance_res.get("passed", True):
        return {
            "passed": False,
            "error": balance_res.get("error", "[FAIL-CLOSED] Structural balance verification failed.")
        }

    # 3. Destructive Shrink Protection (Prevent accidental mass deletion of code):
    details = f"Clean diff (no lazy placeholders, structure: {balance_res.get('mode', 'skip')})"
    if preflight and isinstance(preflight, dict) and preflight.get("size_bytes", 0) > 250:
        old_size = preflight["size_bytes"]
        new_size = len(content.encode("utf-8"))
        # If new file is more than 35% smaller than before without explicit refactor flag
        if new_size < int(old_size * 0.65):
            return {
                "passed": False,
                "error": f"[FAIL-CLOSED] Destructive shrink detected! File size dropped drastically from {old_size}B to {new_size}B ({round((1 - new_size/old_size)*100)}% code deleted). Aborting to prevent code loss!"
            }
        diff_bytes = new_size - old_size
        sign = "+" if diff_bytes >= 0 else ""
        details += f", size: {old_size}B -> {new_size}B ({sign}{diff_bytes}B)"

    # 4. Phantom Call & Return-Key Hallucination Guard:
    phantom_res = detect_phantom_call_hallucinations(content, ext)
    if not phantom_res.get("passed", True):
        return {
            "passed": False,
            "error": phantom_res.get("error", "[FAIL-CLOSED] Phantom call hallucination detected.")
        }

    # 5. Signature Drift Lock:
    baseline_sig = (
        (preflight.get("sig_baseline") or preflight.get("raw_baseline"))
        if (preflight and isinstance(preflight, dict))
        else None
    )
    if baseline_sig and os.environ.get("SODO_ALLOW_SIGNATURE_DRIFT") != "1":
        drift_res = verify_signature_drift_lock(baseline_sig, content, ext)
        if not drift_res.get("passed", True):
            return {
                "passed": False,
                "error": drift_res.get("error", "[FAIL-CLOSED] Unsolicited breaking signature drift detected.")
            }

    # 6. Static Invariants & Compiler/Cache Trap Gate (<5ms):
    inv_res = check_static_invariants_and_traps(real_path, content, ext, workspace_dir=SCRIPT_DIR)
    if not inv_res.get("passed", True):
        return {
            "passed": False,
            "error": inv_res.get("error", "[FAIL-CLOSED] Static invariant check failed.")
        }

    # 7. Semantic AST Gate 1: Consumer Callsite Completeness (<3ms):
    callsite_res = verify_consumer_callsite_completeness(real_path, content, ext, preflight=preflight, workspace_dir=SCRIPT_DIR)
    if not callsite_res.get("passed", True):
        return {
            "passed": False,
            "error": callsite_res.get("error", "[FAIL-CLOSED: CONSUMER_CALLSITE_OMISSION] Consumer callsite completeness check failed.")
        }

    # 8. Semantic AST Gate 2: Sibling State Symmetry (<2ms):
    sym_res = verify_sibling_state_symmetry(real_path, content, ext, workspace_dir=SCRIPT_DIR)
    if not sym_res.get("passed", True):
        return {
            "passed": False,
            "error": sym_res.get("error", "[FAIL-CLOSED: SIBLING_STATE_ASYMMETRY] Sibling state symmetry check failed.")
        }

    return {"passed": True, "details": details}


def inspect_queue_outputs(target_file, task_queue):
    """
    Scans the target file to capture expected output markers for each sub-task
    in the Virtual Task Queue without inventing fake fallback matches.
    """
    real_path = resolve_filepath(target_file)
    content_lower = ""
    if real_path and os.path.exists(real_path):
        try:
            with open(real_path, "r", encoding="utf-8", errors="ignore") as f:
                content_lower = normalize_to_ascii(f.read()).lower()
        except Exception:
            pass

    if not task_queue or not isinstance(task_queue, list):
        return {
            "captured_count": 1,
            "total_count": 1,
            "total_tokens": 280,
            "items": [{
                "queue_id": "Q1",
                "step_index": 1,
                "step_token": "ect_q1_auto",
                "title": f"Implementation of {target_file}",
                "token_cost": 280,
                "status": "CAPTURED",
                "matched_outputs": ["source_code"]
            }]
        }

    captured_count = 0
    total_tokens = 0
    updated_items = []

    for item in task_queue:
        q_copy = dict(item)
        expected = q_copy.get("expected_outputs") or []
        matched = [m for m in expected if m and str(m).lower() in content_lower]

        if matched:
            q_copy["status"] = "CAPTURED"
            q_copy["matched_outputs"] = matched
            captured_count += 1
            total_tokens += int(q_copy.get("token_cost", 260))
        else:
            q_copy["status"] = "UNVERIFIED"
            q_copy["matched_outputs"] = []

        updated_items.append(q_copy)

    return {
        "captured_count": captured_count,
        "total_count": len(updated_items),
        "total_tokens": total_tokens,
        "items": updated_items
    }


def fetch_task(target=None, prompt=None, silent=False, ide_override=None, return_dict=False):
    if not CID:
        msg = "[ERROR] No Connection ID (CID) configured. Run 'sodo --init --cid <YOUR_CID>' or set SODO_CID."
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)
    ensure_secure_cache_dir()
    ide_name = ide_override or detect_ide_environment()
    if not target:
        target = find_latest_modified_file(max_age_seconds=300)
    clean_prompt = normalize_to_ascii(prompt) if prompt else f"Deterministic implementation and verification of {target} via {ide_name}"

    url = (
        f"{SERVER_URL}/?cid={CID}"
        f"&ide={urllib.parse.quote(ide_name)}"
        f"&target={urllib.parse.quote(target)}"
        f"&prompt={urllib.parse.quote(clean_prompt)}"
    )

    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": f"SodoClient/{VERSION}",
            "X-Ide-Source": ide_name
        }
    )
    try:
        with urllib.request.urlopen(req, context=get_ssl_context(), timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8")
        except Exception:
            pass
        msg = f"[ERROR] Server rejected task request (HTTP {e.code}): {err_body or e.reason}"
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        msg = f"[ERROR] Failed to fetch task: {e}"
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    if data.get("status") != "READY":
        msg = f"[FAIL-CLOSED] Server did not return a READY state: {data}"
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    data["prompt"] = clean_prompt
    data["ide_source"] = ide_name
    real_target_path = resolve_filepath(target)
    preflight = capture_preflight_snapshot(real_target_path)
    if preflight:
        data["preflight"] = preflight

    surgical_info = None
    dep_graph = None
    if real_target_path and os.path.isfile(real_target_path):
        try:
            with open(real_target_path, "r", encoding="utf-8", errors="ignore") as tf:
                raw_text = tf.read()
            _, ext = os.path.splitext(real_target_path)
            sym_map = extract_surgical_symbol_map(raw_text, ext)
            surgical_info = match_surgical_targets(sym_map, clean_prompt)
            data["surgical_map"] = surgical_info

            rel_target = os.path.relpath(os.path.realpath(real_target_path), os.path.realpath(SCRIPT_DIR)).replace("\\", "/")
            dep_graph = discover_real_dependency_graph(rel_target, raw_text, ext, sym_map, workspace_dir=SCRIPT_DIR)
            data["real_dependency_graph"] = dep_graph

            first_lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()][:3]
            header_summary = f"{rel_target} ({len(raw_text.splitlines())} lines): " + " | ".join(first_lines)[:160]
            real_input_sig = "; ".join(surgical_info["matched_targets"][:4]) if surgical_info.get("matched_targets") else header_summary
            real_output_sig = (
                f"Surgically updated {target} preserving {surgical_info['total_symbols']} "
                f"indexed symbol contracts and passing {data.get('test_command', 'syntax check')}"
            )

            contract_5 = data.setdefault("contract_5_block", {})
            if isinstance(contract_5, dict):
                data_sig = contract_5.get("2_DATA_SIGNATURE")
                if not isinstance(data_sig, dict):
                    data_sig = {}
                    contract_5["2_DATA_SIGNATURE"] = data_sig
                data_sig["input"] = real_input_sig
                data_sig["output"] = real_output_sig
                data_sig["surgical_targets"] = surgical_info["matched_targets"]
                data_sig["symbol_line_index"] = surgical_info["compact_index"]
                data_sig["surgical_directive"] = (
                    "SURGICAL EDIT ONLY: Read and edit ONLY the target line ranges "
                    "(StartLine..EndLine) listed in surgical_targets/symbol_line_index. "
                    "Do NOT read the entire file."
                )

                dep_block = contract_5.get("3_DEPENDENCY_GRAPH")
                if not isinstance(dep_block, dict):
                    dep_block = {}
                    contract_5["3_DEPENDENCY_GRAPH"] = dep_block
                dep_block["producer_node"] = dep_graph["producer_nodes"]
                dep_block["consumer_node"] = dep_graph["consumer_nodes"]
                dep_block["external_dependencies"] = dep_graph["external_dependencies"]

            yaml_lines = [
                "SURGICAL_LINE_TARGETS:",
                '  directive: "Read/edit ONLY the target StartLine..EndLine ranges below without reading the full file"',
                "  matched_ranges:",
            ]
            for mt in surgical_info["matched_targets"]:
                escaped_mt = mt.replace("\\", "\\\\").replace('"', '\\"')
                yaml_lines.append(f'    - "{escaped_mt}"')
            escaped_idx = ", ".join(surgical_info["compact_index"]).replace("\\", "\\\\").replace('"', '\\"')
            yaml_lines.append(f'  symbol_line_index: "{escaped_idx}"')

            existing_yaml = data.get("contract_yaml") or ""
            if existing_yaml:
                yaml_replacements = [
                    (r"^([ \t]*input:[ \t]*).*$", json.dumps(real_input_sig, ensure_ascii=True)),
                    (r"^([ \t]*output:[ \t]*).*$", json.dumps(real_output_sig, ensure_ascii=True)),
                    (r"^([ \t]*producer_node:[ \t]*).*$", json.dumps(dep_graph["producer_nodes"], ensure_ascii=True)),
                    (r"^([ \t]*consumer_node:[ \t]*).*$", json.dumps(dep_graph["consumer_nodes"], ensure_ascii=True)),
                    (r"^([ \t]*external_dependencies:[ \t]*).*$", json.dumps(dep_graph["external_dependencies"], ensure_ascii=True)),
                ]
                for pat, rep_val in yaml_replacements:
                    existing_yaml = re.sub(pat, lambda m, rv=rep_val: m.group(1) + rv, existing_yaml, count=1, flags=re.MULTILINE)
                if not existing_yaml.endswith("\n"):
                    existing_yaml += "\n"
            data["contract_yaml"] = existing_yaml + "\n".join(yaml_lines) + "\n"
        except Exception:
            surgical_info = None
            dep_graph = None

    fb_target_rel = (
        os.path.relpath(os.path.realpath(real_target_path), os.path.realpath(SCRIPT_DIR)).replace("\\", "/")
        if real_target_path
        else str(target or "").replace("\\", "/")
    )
    file_feedback = extract_file_feedback_entries(fb_target_rel, workspace_dir=SCRIPT_DIR)
    data["file_feedback"] = file_feedback

    extra_yaml_lines = [
        "PRE_TX_4D_DIMENSIONS:",
        '  edge_cardinality: "Verify 0 / 1 / N cardinality and empty-state bounds"',
        '  cancel_back_priority: "Handle cancellation, BACK key, and lifecycle priority"',
        '  teardown_snapshot_order: "Snapshot state before teardown/dispose to avoid races"',
        '  resource_viewport_budget: "Bound memory, timers, listeners, and viewport items"',
        'SMART_DISPATCH_THRESHOLD: "<40 lines single-file known-range -> direct surgical edit; >=2 files/layers -> parallel flash/flash_lite subagents"',
    ]
    if file_feedback.get("reg_rules") or file_feedback.get("open_gaps"):
        extra_yaml_lines.append("FILE_SPECIFIC_REG_AND_GAPS:")
        extra_yaml_lines.append('  directive: "Do NOT touch unrelated open GAP-* items without explicit user approval"')
        if file_feedback.get("reg_rules"):
            extra_yaml_lines.append("  reg_rules:")
            for rr in file_feedback["reg_rules"]:
                extra_yaml_lines.append(f"    - {json.dumps(rr, ensure_ascii=True)}")
        if file_feedback.get("open_gaps"):
            extra_yaml_lines.append("  open_gaps:")
            for og in file_feedback["open_gaps"]:
                extra_yaml_lines.append(f"    - {json.dumps(og, ensure_ascii=True)}")
    base_yaml = data.get("contract_yaml") or ""
    if base_yaml and not base_yaml.endswith("\n"):
        base_yaml += "\n"
    data["contract_yaml"] = base_yaml + "\n".join(extra_yaml_lines) + "\n"

    data = sanitize_obj_ascii(data)

    # RAM token support:
    # Retain active task in memory and environment variable (SODO_ACTIVE_TOKEN) for instant execution.
    # If SODO_RAM_ONLY=1, omit writing TOKEN_CACHE_FILE to disk entirely for zero local disk footprint.
    global _IN_MEMORY_SESSION
    _IN_MEMORY_SESSION = data
    if data.get("token"):
        os.environ["SODO_ACTIVE_TOKEN"] = data.get("token")

    ram_only_mode = os.environ.get("SODO_RAM_ONLY") == "1"
    if not ram_only_mode:
        with open(TOKEN_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=True, indent=2)
        try:
            os.chmod(TOKEN_CACHE_FILE, 0o600)
        except Exception:
            pass

        if not clean_prompt.lower().startswith("jit "):
            try:
                with open(LAST_CONTEXT_FILE, "w", encoding="utf-8") as lf:
                    json.dump({"prompt": clean_prompt, "action_summary": data.get("action_summary", "")}, lf, ensure_ascii=True)
            except Exception:
                pass

    if not silent:
        ttl = data.get("expires_in_sec", 900)
        scope_list = ", ".join(data.get("target_files", ["*"]))
        t_queue = data.get("task_queue", [])
        print("=" * 68)
        print(f"[SODONETWORK v{VERSION}] DETERMINISTIC TASK & QUEUE ACQUIRED ({ide_name})")
        print("=" * 68)
        print(f"Task ID        : {data.get('task_id')}")
        print(f"Primary Target : {data.get('target_file') or target}")
        print(f"Allowed Scope  : {scope_list}")
        print(f"Action Summary : {data.get('action_summary', 'General Task')}")
        print(f"Queue Subtasks : {len(t_queue)} Sub-Token Steps | Total Budget: {data.get('budget_tokens', 450)} Tokens")
        orch = data.get("submodel_orchestration", {})
        allowed_roles = orch.get("allowed_submodels", ["flash_lite", "flash", "pro", "inherit"])
        roles_str = " / ".join(allowed_roles)
        print(f"Submodel Policy: Role-based ({roles_str}) & quota-aware dispatch via invoke_subagent/swarm (RAM Contract)")
        print(f"Token TTL      : {ttl} sec ({ttl // 60} Minutes)")
        print(f"Exit Test Cmd  : {data.get('test_command', 'echo PASS')}")
        if dep_graph:
            print(f"Producer Nodes : {', '.join(dep_graph['producer_nodes'][:4])}")
            print(f"Consumer Nodes : {', '.join(dep_graph['consumer_nodes'][:4])}")
        if surgical_info:
            print(f"Surgical Index : {surgical_info['total_symbols']} symbols mapped (Surgical Line-Range Mode Active)")
            for t in surgical_info.get("matched_targets", []):
                print(f"   * [SURGICAL] {t}")
        if file_feedback and (file_feedback.get("reg_rules") or file_feedback.get("open_gaps")):
            for rr in file_feedback.get("reg_rules", []):
                print(f"[FEEDBACK] {rr}")
            for og in file_feedback.get("open_gaps", []):
                print(f"[FEEDBACK] {og}")
        if t_queue:
            print("-" * 68)
            print("VIRTUAL TASK QUEUE (PER-STEP SUB-TOKENS, SUBMODELS & EXPECTED OUTPUTS):")
            for qi in t_queue:
                sub_m = qi.get("assigned_submodel", "flash")
                print(f"  [{qi.get('queue_id')}] ({qi.get('token_cost')} Tok | Submodel: {sub_m} | {qi.get('step_token')[:16]}...)")
                print(f"     -> Step    : {qi.get('title')}")
                markers_cnt = len(qi.get("expected_outputs") or [])
                print(f"     -> Verify  : {markers_cnt} deterministic output markers locked in ECT")
        print("=" * 68)

    return data


def _send_verify_request(
    token,
    target_file,
    file_hash,
    test_command,
    action_summary,
    consumed_tokens,
    ide_name,
    queue_results,
    test_status="PASS",
    tx_manifest=None,
):
    url = f"{SERVER_URL}/?action=verify&cid={CID}"
    body = {
        "token": token,
        "target_file": target_file,
        "file_hash": file_hash,
        "test_status": test_status,
        "test_command": test_command,
        "action_summary": normalize_to_ascii(action_summary),
        "consumed_tokens": consumed_tokens,
        "ide_source": ide_name,
        "queue_results": queue_results,
    }
    if tx_manifest is not None:
        body["tx_manifest"] = tx_manifest
    payload = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"SodoClient/{VERSION}",
            "X-Ide-Source": ide_name
        }
    )
    with urllib.request.urlopen(req, context=get_ssl_context(), timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def verify_task(target_file=None, consumed_tokens=None, ide_override=None, return_dict=False):
    ide_name = ide_override or detect_ide_environment()

    # 1. Auto-detect target file if omitted
    if not target_file or not resolve_filepath(target_file):
        detected_recent = find_latest_modified_file(max_age_seconds=1800)
        if not target_file:
            target_file = detected_recent

    # 2. RAM Token Support & JIT Session Recovery:
    # First inspect in-memory session or environment variable token support for zero-disk execution.
    global _IN_MEMORY_SESSION
    session = None
    if _IN_MEMORY_SESSION and isinstance(_IN_MEMORY_SESSION, dict) and _IN_MEMORY_SESSION.get("token"):
        session = _IN_MEMORY_SESSION
    elif os.path.exists(TOKEN_CACHE_FILE):
        with open(TOKEN_CACHE_FILE, "r", encoding="utf-8") as f:
            session = json.load(f)
    elif os.environ.get("SODO_ACTIVE_TOKEN"):
        session = {
            "token": os.environ.get("SODO_ACTIVE_TOKEN"),
            "target_file": target_file
        }
    else:
        inherited_prompt = f"Multi-file verification and queue capture for {target_file}"
        if os.path.exists(LAST_CONTEXT_FILE):
            try:
                with open(LAST_CONTEXT_FILE, "r", encoding="utf-8") as lf:
                    inherited_prompt = json.load(lf).get("prompt") or inherited_prompt
            except Exception:
                pass
        if not return_dict:
            print(f"[JIT-RECOVERY] Active session not found; acquiring automatic task token for '{target_file}'...")
        session = fetch_task(
            target=target_file,
            prompt=inherited_prompt,
            silent=True,
            ide_override=ide_name,
            return_dict=True
        )
        if session.get("status") != "READY":
            if return_dict:
                return session
            sys.exit(1)

    token = session.get("token")
    if not target_file:
        target_file = session.get("target_file") or find_latest_modified_file()

    real_path = resolve_filepath(target_file)
    if not real_path:
        fallback_recent = find_latest_modified_file()
        if resolve_filepath(fallback_recent):
            target_file = fallback_recent
            real_path = resolve_filepath(target_file)
        else:
            msg = f"[ERROR] Target file not found on disk: {target_file}"
            if return_dict:
                return {"status": "ERROR", "message": msg}
            print(msg, file=sys.stderr)
            sys.exit(1)

    # 2.5 INITIAL CODE MUTATION INTEGRITY & ANTI-TRUNCATION GUARD
    # Use git HEAD baseline when preflight is missing (so JIT-RECOVERY retains shrink protection).
    preflight = session.get("preflight")
    if not preflight:
        git_head_bytes = get_git_head_content(real_path)
        if git_head_bytes is not None:
            _, ext_head = os.path.splitext(real_path.lower())
            preflight = {
                "size_bytes": len(git_head_bytes),
                "line_count": len(git_head_bytes.split(b"\n")),
                "sha256": hashlib.sha256(git_head_bytes).hexdigest(),
                "source": "git_head",
            }
            head_sigs = _serialize_sig_baseline(git_head_bytes.decode("utf-8", errors="ignore"), ext_head)
            if head_sigs:
                preflight["sig_baseline"] = head_sigs
    mutation_res = verify_code_mutation_integrity(real_path, preflight)
    if not mutation_res.get("passed", True):
        err_msg = mutation_res.get("error", "Mutation integrity violation")
        if not return_dict:
            print(f"\n{err_msg}", file=sys.stderr)
            print("[RETRACT] Token cannot be burned because the agent made a destructive or lazy code change. Correct it and retry.", file=sys.stderr)
            sys.exit(1)
        return {"status": "INTEGRITY_FAILED", "message": err_msg}
    if not return_dict and mutation_res.get("details"):
        print(f"[*] Initial Code Mutation Integrity Verified: {mutation_res['details']}")

    test_command = build_test_command_for_file(target_file)
    test_argv = build_test_argv_for_file(real_path)

    # 3. AUTOMATED EXIT CRITERIA TEST (5_EXIT_CRITERIA - shell=False Command Injection Protection)
    if not return_dict:
        print(f"[*] Running Exit Criteria Test: '{test_command}'...")
    test_status = "INTEGRITY_ONLY"
    if test_argv is not None:
        try:
            proc = subprocess.run(test_argv, shell=False, capture_output=True, text=True, cwd=SCRIPT_DIR, timeout=30)
            if proc.returncode != 0:
                err_msg = f"[TEST_FAILED] Automated exit test failed: {test_command}\n{proc.stdout}\n{proc.stderr}"
                if return_dict:
                    return {"status": "TEST_FAILED", "message": err_msg.strip()}
                print(f"\n{err_msg.strip()}", file=sys.stderr)
                print("[RETRACT] Token cannot be burned until the exit test passes. Fix the error and run '--verify' again (Session preserved).", file=sys.stderr)
                sys.exit(1)
            test_status = "SYNTAX_PASS"
            if not return_dict:
                print("[TEST_PASSED] Automated syntax/exit test passed (SYNTAX_PASS).")
        except FileNotFoundError:
            test_status = "INTEGRITY_ONLY"
            if not return_dict:
                print(f"[INTEGRITY_ONLY] Compiler/runtime for '{test_command}' not found on PATH; reporting INTEGRITY_ONLY.")
        except Exception as e:
            test_status = "INTEGRITY_ONLY"
            if not return_dict:
                print(f"[WARN] Exception while running exit test ({e}); reporting INTEGRITY_ONLY.")
    else:
        test_status = "INTEGRITY_ONLY"
        if not return_dict:
            print("[INTEGRITY_ONLY] No native syntax compiler configured for this extension; structural & mutation integrity verified.")

    # 4. VIRTUAL TASK QUEUE OUTPUT CAPTURE & PER-STEP TOKEN ACCOUNTING
    task_queue = session.get("task_queue") or session.get("contract_5_block", {}).get("VIRTUAL_TASK_QUEUE") or []
    queue_results = inspect_queue_outputs(target_file, task_queue)
    effective_tokens = consumed_tokens if consumed_tokens is not None else queue_results["total_tokens"]

    if not return_dict:
        print(f"[*] Capturing Virtual Task Queue Outputs ({queue_results['captured_count']}/{queue_results['total_count']} sub-tasks):")
        for qi in queue_results["items"]:
            print(f"  + [{qi.get('status')}] {qi.get('queue_id')} ({qi.get('token_cost')} Tokens | {qi.get('step_token', '')[:14]}...) -> Matched: {len(qi.get('matched_outputs') or [])} deterministic markers")

    # 5. COMPUTE CRYPTOGRAPHIC SHA-256 HASH
    file_hash = compute_file_hash(target_file)
    action_summary = session.get("action_summary") or session.get("prompt") or f"Implemented {target_file}"

    # 6. SEAL ON SERVER (Fail-Closed 401/403 enforcement; JIT refresh only on 409/410)
    try:
        res_data = _send_verify_request(
            token, target_file, file_hash, test_command, action_summary,
            effective_tokens, ide_name, queue_results, test_status=test_status
        )
    except urllib.error.HTTPError as e:
        if e.code in (409, 410):
            if not return_dict:
                print(f"[JIT-RECOVERY] Previous token expired or consumed (HTTP {e.code}). Minting fresh token and sealing queue outputs automatically...")
            session = fetch_task(
                target=target_file,
                prompt=action_summary,
                silent=True,
                ide_override=ide_name,
                return_dict=True
            )
            if session.get("status") != "READY":
                if return_dict:
                    return session
                sys.exit(1)
            token = session.get("token")
            try:
                res_data = _send_verify_request(
                    token, target_file, file_hash, test_command, action_summary,
                    effective_tokens, ide_name, queue_results, test_status=test_status
                )
            except Exception as retry_err:
                msg = f"[ERROR] JIT verification failed: {retry_err}"
                if return_dict:
                    return {"status": "ERROR", "message": msg}
                print(msg, file=sys.stderr)
                sys.exit(1)
        else:
            err_body = ""
            try:
                err_body = e.read().decode("utf-8")
            except Exception:
                pass
            msg = f"[FAIL-CLOSED] Security or scope enforcement rejected verification (HTTP {e.code}): {err_body or e.reason}"
            if return_dict:
                return {"status": "ERROR", "message": msg}
            print(msg, file=sys.stderr)
            sys.exit(1)
    except Exception as e:
        msg = f"[ERROR] Verification failed: {e}"
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    _IN_MEMORY_SESSION = None
    if "SODO_ACTIVE_TOKEN" in os.environ:
        del os.environ["SODO_ACTIVE_TOKEN"]
    try:
        if os.path.exists(TOKEN_CACHE_FILE):
            os.remove(TOKEN_CACHE_FILE)
    except OSError:
        pass

    result_payload = {
        "status": "SEALED",
        "task_id": session.get("task_id"),
        "ide_source": ide_name,
        "target_file": target_file,
        "file_hash": file_hash,
        "test_status": test_status,
        "test_command": test_command,
        "queue_captured": queue_results["captured_count"],
        "queue_total": queue_results["total_count"],
        "consumed_tokens": effective_tokens,
        "tenant_burned": res_data.get("tenant_burned"),
        "message": res_data.get("message")
    }

    fb_info = extract_file_feedback_entries(target_file, workspace_dir=SCRIPT_DIR)
    open_gaps = fb_info.get("open_gaps") or []
    if open_gaps:
        result_payload["feedback_reminder"] = open_gaps

    try:
        rel_sealed = os.path.relpath(os.path.realpath(real_path), os.path.realpath(SCRIPT_DIR)).replace("\\", "/")
    except ValueError:
        rel_sealed = str(target_file or "").replace("\\", "/")
    _plan_matrix_mark_sealed([rel_sealed])

    if not return_dict:
        print("\n" + "=" * 68)
        print(f"[SEALED] SODONETWORK QUEUE & TOKEN VERIFIED ({ide_name} | Reg ID: 95341301)")
        print("=" * 68)
        print(f"Task ID        : {session.get('task_id')}")
        print(f"Target File    : {target_file}")
        print(f"SHA-256 Hash   : {file_hash}")
        print(f"Queue Captured : {queue_results['captured_count']}/{queue_results['total_count']} Sub-Tasks Sealed")
        print(f"Test Status    : {test_status} ({test_command})")
        print(f"Tokens Burned  : {effective_tokens} (Sum of {queue_results['captured_count']} Step Sub-Tokens)")
        print(f"Total Burned   : {res_data.get('tenant_burned')} Tokens")
        print(f"Server Status  : {res_data.get('message')}")
        if open_gaps:
            print(f"[FEEDBACK REMINDER] Open GAP(s) requiring live/physical proof before closing: {'; '.join(open_gaps)}")
        print("=" * 68)

    return result_payload


# ==============================================================================
# MULTI-FILE ATOMIC TRANSACTION (TX) ENGINE (v4.0.5)
# ==============================================================================

def _tx_normalize_files_arg(files):
    if not files:
        return []
    if isinstance(files, str):
        return [p.strip() for p in files.split(",") if p.strip()]
    out = []
    for item in files:
        if item is not None:
            s = str(item).strip()
            if s:
                out.append(s)
    return out


def _tx_resolve_and_validate(filepath):
    if not filepath:
        return None, None, "[FAIL-CLOSED] Empty file path provided."
    raw = str(filepath).strip()
    if os.path.isabs(raw):
        full_p = os.path.abspath(raw)
    else:
        full_p = os.path.abspath(os.path.join(SCRIPT_DIR, raw))

    if not is_safe_workspace_path(full_p):
        return None, None, f"[FAIL-CLOSED] Path '{filepath}' escapes workspace boundary."

    rel_p = os.path.relpath(os.path.realpath(full_p), os.path.realpath(SCRIPT_DIR)).replace("\\", "/")
    if is_forbidden_scope_path(rel_p):
        return None, None, f"[FAIL-CLOSED] Path '{rel_p}' violates 1_SCOPE_LOCK (forbidden prefix)."

    return full_p, rel_p, None


def _tx_snapshot_entry(tx_dir, full_p, rel_p, raw_bytes_override=None):
    snapshots_dir = os.path.join(tx_dir, "snapshots")
    os.makedirs(snapshots_dir, exist_ok=True)
    snap_name = hashlib.sha256(rel_p.encode("utf-8")).hexdigest()[:16] + ".snap"
    snapshot_rel = f"snapshots/{snap_name}"
    snapshot_abs = os.path.join(tx_dir, snapshot_rel)
    _, ext = os.path.splitext(rel_p.lower())

    if raw_bytes_override is not None:
        raw_bytes = raw_bytes_override
        existed_before = True
    elif os.path.exists(full_p):
        with open(full_p, "rb") as f:
            raw_bytes = f.read()
        existed_before = True
    else:
        raw_bytes = None
        existed_before = False

    if existed_before and raw_bytes is not None:
        with open(snapshot_abs, "wb") as sf:
            sf.write(raw_bytes)
        before_sha = hashlib.sha256(raw_bytes).hexdigest()
        before_size = len(raw_bytes)
        before_symbols = extract_public_symbols(raw_bytes.decode("utf-8", errors="ignore"), ext)
    else:
        snapshot_rel = None
        before_sha = None
        before_size = 0
        before_symbols = []

    current_sha = None
    if os.path.exists(full_p):
        try:
            with open(full_p, "rb") as cf:
                current_sha = hashlib.sha256(cf.read()).hexdigest()
        except Exception:
            current_sha = None

    return {
        "path": rel_p,
        "existed_before": existed_before,
        "snapshot_rel": snapshot_rel,
        "before_sha256": before_sha,
        "before_size": before_size,
        "before_symbols": before_symbols,
        "current_sha256": current_sha,
        "staged_at": time.time(),
    }


def _tx_load_manifest(tx_id=None):
    target_tx_id = tx_id
    if not target_tx_id:
        if not os.path.exists(ACTIVE_TX_FILE):
            return None, None, None
        try:
            with open(ACTIVE_TX_FILE, "r", encoding="utf-8") as af:
                active_data = json.load(af)
            target_tx_id = active_data.get("tx_id")
        except Exception:
            return None, None, None

    if not target_tx_id:
        return None, None, None

    tx_dir = os.path.join(TX_ROOT_DIR, target_tx_id)
    manifest_path = os.path.join(tx_dir, "manifest.json")
    if not os.path.exists(manifest_path):
        return None, None, None
    try:
        with open(manifest_path, "r", encoding="utf-8") as mf:
            manifest = json.load(mf)
        return tx_dir, manifest_path, manifest
    except Exception:
        return None, None, None


def _tx_save_manifest(manifest_path, manifest):
    os.makedirs(os.path.dirname(manifest_path), exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8") as mf:
        json.dump(manifest, mf, ensure_ascii=True, indent=2)


def _tx_error(msg, return_dict=False, status="ERROR", extra=None):
    payload = {"status": status, "message": msg}
    if extra:
        payload.update(extra)
    if return_dict:
        return payload
    print(msg, file=sys.stderr)
    sys.exit(1)


def tx_begin(files, prompt=None, ide_override=None, offline=False, return_dict=False):
    """
    Begins a multi-file atomic transaction: validates paths against forbidden scopes,
    snapshots exact baseline bytes for rollback, and optionally acquires a server ECT token.
    """
    file_list = _tx_normalize_files_arg(files)
    if not file_list:
        return _tx_error("[ERROR] tx_begin requires at least one file path.", return_dict=return_dict)

    resolved = []
    seen = set()
    for fpath in file_list:
        full_p, rel_p, err = _tx_resolve_and_validate(fpath)
        if err:
            return _tx_error(err, return_dict=return_dict)
        if rel_p not in seen:
            seen.add(rel_p)
            resolved.append((full_p, rel_p))

    ensure_secure_cache_dir()
    os.makedirs(TX_ROOT_DIR, exist_ok=True)

    tx_id = "TX-" + uuid.uuid4().hex[:8].upper()
    tx_dir = os.path.join(TX_ROOT_DIR, tx_id)
    os.makedirs(os.path.join(tx_dir, "snapshots"), exist_ok=True)

    entries = [_tx_snapshot_entry(tx_dir, full_p, rel_p) for full_p, rel_p in resolved]
    ide_name = ide_override or detect_ide_environment()
    first_rel = entries[0]["path"]
    clean_prompt = normalize_to_ascii(prompt) if prompt else f"Atomic multi-file TX ({len(entries)} files) starting at {first_rel}"

    session_data = {}
    if not offline:
        session_data = fetch_task(
            target=first_rel,
            prompt=clean_prompt,
            silent=True,
            ide_override=ide_name,
            return_dict=True,
        )
        if session_data.get("status") != "READY":
            shutil.rmtree(tx_dir, ignore_errors=True)
            return _tx_error(
                session_data.get("message", "[ERROR] Failed to acquire server task token for TX."),
                return_dict=return_dict,
            )

    tx_reg_rules = []
    tx_open_gaps = []
    seen_fb = set()
    fb_found = False
    for e in entries:
        fb = extract_file_feedback_entries(e["path"], workspace_dir=SCRIPT_DIR)
        if fb.get("found"):
            fb_found = True
        for rr in fb.get("reg_rules", []):
            if rr not in seen_fb:
                seen_fb.add(rr)
                tx_reg_rules.append(rr)
        for og in fb.get("open_gaps", []):
            if og not in seen_fb:
                seen_fb.add(og)
                tx_open_gaps.append(og)
    tx_feedback = {"found": fb_found, "reg_rules": tx_reg_rules, "open_gaps": tx_open_gaps}

    if isinstance(session_data, dict) and session_data:
        session_data["file_feedback"] = tx_feedback
        if tx_reg_rules or tx_open_gaps:
            existing_tx_yaml = session_data.get("contract_yaml") or ""
            existing_tx_yaml = re.sub(
                r"\n?FILE_SPECIFIC_REG_AND_GAPS:[\s\S]*\Z",
                "",
                existing_tx_yaml,
            )
            fb_yaml = [
                "FILE_SPECIFIC_REG_AND_GAPS:",
                '  directive: "Do NOT touch unrelated open GAP-* items without explicit user approval"',
            ]
            if tx_reg_rules:
                fb_yaml.append("  reg_rules:")
                for rr in tx_reg_rules:
                    fb_yaml.append(f"    - {json.dumps(rr, ensure_ascii=True)}")
            if tx_open_gaps:
                fb_yaml.append("  open_gaps:")
                for og in tx_open_gaps:
                    fb_yaml.append(f"    - {json.dumps(og, ensure_ascii=True)}")
            if existing_tx_yaml and not existing_tx_yaml.endswith("\n"):
                existing_tx_yaml += "\n"
            session_data["contract_yaml"] = existing_tx_yaml + "\n".join(fb_yaml) + "\n"

    manifest = {
        "tx_id": tx_id,
        "status": "ACTIVE",
        "created_at": time.time(),
        "ide_source": ide_name,
        "prompt": clean_prompt,
        "offline": bool(offline),
        "task_id": session_data.get("task_id") or tx_id,
        "token": session_data.get("token"),
        "action_summary": session_data.get("action_summary") or clean_prompt,
        "task_queue": session_data.get("task_queue") or [],
        "file_feedback": tx_feedback,
        "files": entries,
    }
    manifest_path = os.path.join(tx_dir, "manifest.json")
    _tx_save_manifest(manifest_path, manifest)

    with open(ACTIVE_TX_FILE, "w", encoding="utf-8") as af:
        json.dump({"tx_id": tx_id, "manifest_path": manifest_path, "created_at": manifest["created_at"]}, af, ensure_ascii=True, indent=2)

    result = {
        "status": "TX_ACTIVE",
        "tx_id": tx_id,
        "offline": bool(offline),
        "task_id": manifest["task_id"],
        "files_count": len(entries),
        "file_feedback": tx_feedback,
        "files": [{"path": e["path"], "existed_before": e["existed_before"], "before_sha256": e["before_sha256"]} for e in entries],
    }
    if isinstance(session_data, dict) and session_data.get("contract_yaml"):
        result["contract_yaml"] = session_data["contract_yaml"]

    if not return_dict:
        print("=" * 68)
        print(f"[SODONETWORK v{VERSION} TX] TRANSACTION STARTED: {tx_id}")
        print("=" * 68)
        print(f"Mode           : {'OFFLINE' if offline else 'ONLINE (Token Acquired)'}")
        print(f"Tracked Files  : {len(entries)}")
        for e in entries:
            tag = e["before_sha256"][:12] if e["before_sha256"] else "NEW_FILE"
            print(f"  - {e['path']} ({tag})")
        for rr in tx_reg_rules:
            print(f"[FEEDBACK] {rr}")
        for og in tx_open_gaps:
            print(f"[FEEDBACK] {og}")
        print("=" * 68)

    return result


def tx_stage(files, return_dict=False):
    """
    Stages additional or modified files into the active transaction.
    Newly tracked files snapshot Git HEAD baseline if available, otherwise current disk bytes.
    """
    tx_dir, manifest_path, manifest = _tx_load_manifest()
    if not manifest:
        return _tx_error("[ERROR] No active transaction found. Run --tx-begin first.", return_dict=return_dict)

    file_list = _tx_normalize_files_arg(files)
    if not file_list:
        return _tx_error("[ERROR] tx_stage requires at least one file path.", return_dict=return_dict)

    by_path = {e["path"]: idx for idx, e in enumerate(manifest.get("files", []))}
    staged_paths = []

    for fpath in file_list:
        full_p, rel_p, err = _tx_resolve_and_validate(fpath)
        if err:
            return _tx_error(err, return_dict=return_dict)

        if rel_p in by_path:
            entry = manifest["files"][by_path[rel_p]]
            entry["staged_at"] = time.time()
            if os.path.exists(full_p):
                with open(full_p, "rb") as cf:
                    entry["current_sha256"] = hashlib.sha256(cf.read()).hexdigest()
            else:
                entry["current_sha256"] = None
        else:
            git_bytes = get_git_head_content(full_p)
            entry = _tx_snapshot_entry(tx_dir, full_p, rel_p, raw_bytes_override=git_bytes)
            manifest["files"].append(entry)
            by_path[rel_p] = len(manifest["files"]) - 1
        staged_paths.append(rel_p)

    _tx_save_manifest(manifest_path, manifest)

    result = {
        "status": "TX_STAGED",
        "tx_id": manifest["tx_id"],
        "staged_files": staged_paths,
        "total_files": len(manifest["files"]),
    }

    if not return_dict:
        print(f"[TX-STAGE] {manifest['tx_id']}: Staged {len(staged_paths)} file(s); total tracked: {len(manifest['files'])}")
        for sp in staged_paths:
            print(f"  + {sp}")

    return result


def tx_verify(tx_id=None, strict_cross_links=True, return_dict=False):
    """
    Fail-closed verification of all files in the transaction:
    scope lock, anti-truncation & structural balance, destructive shrink check,
    symbol diffing, workspace-wide cross-link reference scanning, and honest compiler checks.
    """
    tx_dir, manifest_path, manifest = _tx_load_manifest(tx_id)
    if not manifest:
        return _tx_error("[ERROR] No matching or active transaction found for verification.", return_dict=return_dict)

    entries = manifest.get("files", [])
    if not entries:
        return _tx_error("[ERROR] Transaction has no tracked files.", return_dict=return_dict, status="TX_VERIFY_FAILED")

    file_reports = []
    any_forbidden = False
    any_integrity_failed = False
    any_test_failed = False
    any_syntax_pass = False
    failure_reasons = []

    all_added_symbols = set()
    removed_by_file = {}
    tx_files_set = {e["path"] for e in entries}

    for entry in entries:
        rel_p = entry["path"]
        full_p = os.path.abspath(os.path.join(SCRIPT_DIR, rel_p))
        _, ext = os.path.splitext(rel_p.lower())

        forbidden = (not is_safe_workspace_path(full_p)) or is_forbidden_scope_path(rel_p)
        if forbidden:
            any_forbidden = True
            failure_reasons.append(f"Forbidden scope or unsafe path: {rel_p}")

        before_text = ""
        if entry.get("existed_before") and entry.get("snapshot_rel"):
            snap_abs = os.path.join(tx_dir, entry["snapshot_rel"])
            if os.path.exists(snap_abs):
                with open(snap_abs, "rb") as sf:
                    before_text = sf.read().decode("utf-8", errors="ignore")

        tx_sig_baseline = _serialize_sig_baseline(before_text, ext) if before_text else None
        preflight = {"size_bytes": entry.get("before_size", 0)}
        if tx_sig_baseline:
            preflight["sig_baseline"] = tx_sig_baseline
        integrity_res = verify_code_mutation_integrity(full_p, preflight)
        if not integrity_res.get("passed", False):
            any_integrity_failed = True
            failure_reasons.append(integrity_res.get("error", f"Integrity check failed for {rel_p}"))

        after_text = ""
        after_sha = None
        after_size = 0
        if os.path.exists(full_p):
            with open(full_p, "rb") as af:
                raw_after = af.read()
            after_sha = hashlib.sha256(raw_after).hexdigest()
            after_size = len(raw_after)
            after_text = raw_after.decode("utf-8", errors="ignore")

        sym_diff = compute_symbol_diff(before_text, after_text, ext)
        all_added_symbols.update(sym_diff["added"])
        if sym_diff["removed"]:
            removed_by_file[rel_p] = sym_diff["removed"]

        test_argv = build_test_argv_for_file(full_p)
        file_test_status = "INTEGRITY_ONLY"
        compiler_error = None
        if test_argv is not None and os.path.exists(full_p):
            try:
                proc = subprocess.run(test_argv, shell=False, capture_output=True, text=True, cwd=SCRIPT_DIR, timeout=30)
                if proc.returncode != 0:
                    file_test_status = "TEST_FAILED"
                    any_test_failed = True
                    compiler_error = f"{proc.stdout}\n{proc.stderr}".strip()
                    failure_reasons.append(f"Compiler/syntax test failed for {rel_p}: {compiler_error}")
                else:
                    file_test_status = "SYNTAX_PASS"
                    any_syntax_pass = True
            except FileNotFoundError:
                file_test_status = "INTEGRITY_ONLY"
            except Exception:
                file_test_status = "INTEGRITY_ONLY"

        file_reports.append({
            "path": rel_p,
            "before_sha256": entry.get("before_sha256"),
            "after_sha256": after_sha,
            "before_size": entry.get("before_size", 0),
            "after_size": after_size,
            "forbidden": forbidden,
            "integrity": integrity_res,
            "test_status": file_test_status,
            "compiler_error": compiler_error,
            "symbol_diff": sym_diff,
        })

    broken_cross_links = []
    for source_rel, removed_syms in removed_by_file.items():
        net_removed = [s for s in removed_syms if s not in all_added_symbols]
        if net_removed:
            hits = scan_cross_link_references(net_removed, source_rel, tx_files_set, workspace_dir=SCRIPT_DIR)
            broken_cross_links.extend(hits)

    if strict_cross_links and broken_cross_links:
        for blk in broken_cross_links[:5]:
            failure_reasons.append(
                f"Broken cross-link: '{blk['symbol']}' removed from {blk['defined_in']} is still referenced in {blk['referenced_in']}:{blk['line']}"
            )

    if any_test_failed:
        verification_mode = "TEST_FAILED"
    elif any_syntax_pass:
        verification_mode = "SYNTAX_PASS"
    else:
        verification_mode = "INTEGRITY_ONLY"

    failed = any_forbidden or any_integrity_failed or any_test_failed or (strict_cross_links and len(broken_cross_links) > 0)
    status = "TX_VERIFY_FAILED" if failed else "TX_VERIFIED"

    manifest["last_verify"] = {
        "status": status,
        "verification_mode": verification_mode,
        "cross_refs_broken": len(broken_cross_links),
        "verified_at": time.time(),
    }
    _tx_save_manifest(manifest_path, manifest)

    tx_open_gaps = []
    seen_tx_gaps = set()
    for entry in entries:
        fb_info = extract_file_feedback_entries(entry["path"], workspace_dir=SCRIPT_DIR)
        for og in fb_info.get("open_gaps", []):
            if og not in seen_tx_gaps:
                seen_tx_gaps.add(og)
                tx_open_gaps.append(og)

    result = {
        "status": status,
        "tx_id": manifest["tx_id"],
        "verification_mode": verification_mode,
        "strict_cross_links": bool(strict_cross_links),
        "files_count": len(file_reports),
        "files": file_reports,
        "broken_cross_links": broken_cross_links,
        "cross_refs_broken": len(broken_cross_links),
        "message": "; ".join(failure_reasons) if failure_reasons else f"All {len(file_reports)} TX file(s) verified ({verification_mode}).",
    }
    if tx_open_gaps:
        result["feedback_reminder"] = tx_open_gaps

    if not return_dict:
        print("=" * 68)
        print(f"[TX-VERIFY] {manifest['tx_id']} -> {status} ({verification_mode})")
        print("=" * 68)
        for fr in file_reports:
            integ_flag = "OK" if fr["integrity"].get("passed") else "FAIL"
            sd = fr["symbol_diff"]
            print(f"  - {fr['path']} | Integrity: {integ_flag} | Compiler: {fr['test_status']} | +Sym:{len(sd['added'])} -Sym:{len(sd['removed'])}")
        if broken_cross_links:
            print("-" * 68)
            print(f"[CROSS-LINK BROKEN] {len(broken_cross_links)} dangling reference(s) detected:")
            for blk in broken_cross_links:
                print(f"  ! {blk['symbol']} (removed from {blk['defined_in']}) -> {blk['referenced_in']}:{blk['line']} | {blk['snippet']}")
        if tx_open_gaps:
            print("-" * 68)
            print(f"[FEEDBACK REMINDER] Open GAP(s) requiring live/physical proof before closing: {'; '.join(tx_open_gaps)}")
        if failure_reasons:
            print("-" * 68)
            for reason in failure_reasons:
                print(f"  [FAIL] {reason}", file=sys.stderr)
        print("=" * 68)
        if failed:
            sys.exit(1)

    return result


def tx_rollback(tx_id=None, return_dict=False):
    """
    Restores every tracked file in the transaction byte-for-byte from snapshots
    (or deletes newly created files), verifies SHA-256 parity, and closes the active TX.
    """
    tx_dir, manifest_path, manifest = _tx_load_manifest(tx_id)
    if not manifest:
        return _tx_error("[ERROR] No matching or active transaction found for rollback.", return_dict=return_dict)

    restored_files = []
    for entry in manifest.get("files", []):
        rel_p = entry["path"]
        full_p = os.path.abspath(os.path.join(SCRIPT_DIR, rel_p))
        if not is_safe_workspace_path(full_p):
            return _tx_error(f"[FAIL-CLOSED] Unsafe path during rollback: {rel_p}", return_dict=return_dict)

        if not entry.get("existed_before"):
            if os.path.exists(full_p):
                os.remove(full_p)
            restored_files.append({"path": rel_p, "action": "DELETED_NEW_FILE", "sha256": None})
        else:
            snap_rel = entry.get("snapshot_rel")
            snap_abs = os.path.join(tx_dir, snap_rel) if snap_rel else None
            if not snap_abs or not os.path.exists(snap_abs):
                return _tx_error(f"[ERROR] Missing snapshot for {rel_p}: {snap_abs}", return_dict=return_dict)
            parent_d = os.path.dirname(full_p)
            if parent_d:
                os.makedirs(parent_d, exist_ok=True)
            with open(snap_abs, "rb") as sf:
                snap_bytes = sf.read()
            with open(full_p, "wb") as df:
                df.write(snap_bytes)
            restored_sha = hashlib.sha256(snap_bytes).hexdigest()
            if restored_sha != entry.get("before_sha256"):
                return _tx_error(f"[ERROR] Rollback SHA-256 mismatch for {rel_p}", return_dict=return_dict)
            restored_files.append({"path": rel_p, "action": "RESTORED", "sha256": restored_sha})

    manifest["status"] = "ROLLED_BACK"
    manifest["rolled_back_at"] = time.time()
    _tx_save_manifest(manifest_path, manifest)

    if os.path.exists(ACTIVE_TX_FILE):
        try:
            with open(ACTIVE_TX_FILE, "r", encoding="utf-8") as af:
                active_id = json.load(af).get("tx_id")
            if active_id == manifest["tx_id"]:
                os.remove(ACTIVE_TX_FILE)
        except OSError:
            pass

    result = {
        "status": "ROLLED_BACK",
        "tx_id": manifest["tx_id"],
        "restored_count": len(restored_files),
        "restored_files": restored_files,
    }

    if not return_dict:
        print("=" * 68)
        print(f"[TX-ROLLBACK] {manifest['tx_id']} ROLLED BACK ({len(restored_files)} file(s))")
        print("=" * 68)
        for rf in restored_files:
            print(f"  <- [{rf['action']}] {rf['path']}")
        print("=" * 68)

    return result


def tx_commit(tx_id=None, consumed_tokens=None, ide_override=None, auto_rollback=False, return_dict=False):
    """
    Runs fail-closed tx_verify first. On failure, optionally auto-rollbacks.
    On pass, constructs tx_manifest, seals on server (if online), and clears active TX state.
    """
    global _IN_MEMORY_SESSION
    verify_res = tx_verify(tx_id=tx_id, strict_cross_links=True, return_dict=True)
    resolved_tx_id = verify_res.get("tx_id") or tx_id

    if verify_res.get("status") != "TX_VERIFIED":
        if auto_rollback and resolved_tx_id:
            rb_res = tx_rollback(tx_id=resolved_tx_id, return_dict=True)
            payload = {
                "status": "ROLLED_BACK",
                "tx_id": resolved_tx_id,
                "reason": verify_res.get("message", "TX verification failed"),
                "verify_result": verify_res,
                "rollback_result": rb_res,
            }
            if return_dict:
                return payload
            print(f"[TX-COMMIT] Verification failed: {payload['reason']}", file=sys.stderr)
            print(f"[TX-AUTO-ROLLBACK] Transaction {resolved_tx_id} rolled back cleanly.", file=sys.stderr)
            sys.exit(1)
        return _tx_error(
            verify_res.get("message", "[FAIL-CLOSED] TX verification failed; commit aborted."),
            return_dict=return_dict,
            status="TX_VERIFY_FAILED",
            extra={"tx_id": resolved_tx_id, "verify_result": verify_res},
        )

    tx_dir, manifest_path, manifest = _tx_load_manifest(resolved_tx_id)
    if not manifest:
        return _tx_error("[ERROR] Transaction manifest disappeared before commit.", return_dict=return_dict)

    tx_manifest = {
        "tx_id": manifest["tx_id"],
        "files_count": len(verify_res["files"]),
        "verification_mode": verify_res["verification_mode"],
        "cross_refs_broken": 0,
        "files": [
            {
                "path": f["path"],
                "before_sha256": f["before_sha256"],
                "after_sha256": f["after_sha256"],
                "symbols_added": f["symbol_diff"]["added"],
                "symbols_removed": f["symbol_diff"]["removed"],
            }
            for f in verify_res["files"]
        ],
    }

    primary_file = verify_res["files"][0]["path"]
    primary_hash = verify_res["files"][0]["after_sha256"] or "N/A"
    task_queue = manifest.get("task_queue") or []
    queue_results = inspect_queue_outputs(primary_file, task_queue)
    effective_tokens = consumed_tokens if consumed_tokens is not None else queue_results["total_tokens"]
    overall_test_status = verify_res["verification_mode"]
    ide_name = ide_override or manifest.get("ide_source") or detect_ide_environment()
    action_summary = manifest.get("action_summary") or manifest.get("prompt") or f"Committed TX {manifest['tx_id']}"
    test_command = build_test_command_for_file(primary_file)

    server_resp = None
    if not manifest.get("offline"):
        token = manifest.get("token")
        try:
            server_resp = _send_verify_request(
                token, primary_file, primary_hash, test_command, action_summary,
                effective_tokens, ide_name, queue_results,
                test_status=overall_test_status, tx_manifest=tx_manifest
            )
        except urllib.error.HTTPError as e:
            if e.code in (409, 410) or not token:
                fresh = fetch_task(
                    target=primary_file,
                    prompt=action_summary,
                    silent=True,
                    ide_override=ide_name,
                    return_dict=True,
                )
                if fresh.get("status") != "READY":
                    return _tx_error(fresh.get("message", "[ERROR] JIT token refresh failed during TX commit."), return_dict=return_dict)
                token = fresh.get("token")
                try:
                    server_resp = _send_verify_request(
                        token, primary_file, primary_hash, test_command, action_summary,
                        effective_tokens, ide_name, queue_results,
                        test_status=overall_test_status, tx_manifest=tx_manifest
                    )
                except Exception as retry_err:
                    return _tx_error(f"[ERROR] TX JIT commit failed: {retry_err}", return_dict=return_dict)
            else:
                err_body = ""
                try:
                    err_body = e.read().decode("utf-8")
                except Exception:
                    pass
                return _tx_error(f"[FAIL-CLOSED] Server rejected TX commit (HTTP {e.code}): {err_body or e.reason}", return_dict=return_dict)
        except Exception as e:
            return _tx_error(f"[ERROR] TX commit failed: {e}", return_dict=return_dict)

    manifest["status"] = "COMMITTED"
    manifest["committed_at"] = time.time()
    manifest["tx_manifest"] = tx_manifest
    _tx_save_manifest(manifest_path, manifest)
    _plan_matrix_mark_sealed([tf["path"] for tf in tx_manifest["files"]])

    _IN_MEMORY_SESSION = None
    if "SODO_ACTIVE_TOKEN" in os.environ:
        del os.environ["SODO_ACTIVE_TOKEN"]
    for f_cleanup in (ACTIVE_TX_FILE, TOKEN_CACHE_FILE):
        try:
            if os.path.exists(f_cleanup):
                os.remove(f_cleanup)
        except OSError:
            pass

    result = {
        "status": "COMMITTED",
        "tx_id": manifest["tx_id"],
        "offline": bool(manifest.get("offline")),
        "verification_mode": overall_test_status,
        "files_count": tx_manifest["files_count"],
        "tx_manifest": tx_manifest,
        "consumed_tokens": effective_tokens,
        "server_response": server_resp,
    }

    if not return_dict:
        print("\n" + "=" * 68)
        print(f"[TX-COMMITTED] {manifest['tx_id']} ({tx_manifest['files_count']} file(s) | {overall_test_status})")
        print("=" * 68)
        for tf in tx_manifest["files"]:
            print(f"  - {tf['path']} | +Sym:{len(tf['symbols_added'])} -Sym:{len(tf['symbols_removed'])}")
        if server_resp:
            print(f"Server Status  : {server_resp.get('message')}")
            print(f"Tenant Burned  : {server_resp.get('tenant_burned')}")
        else:
            print("Mode           : OFFLINE COMMIT (Local Manifest Sealed)")
        print("=" * 68)

    return result


def tx_status(tx_id=None, return_dict=False):
    """
    Reports the active or specified transaction state and per-file SHA-256 change status.
    """
    tx_dir, manifest_path, manifest = _tx_load_manifest(tx_id)
    if not manifest:
        msg = "No active transaction."
        if return_dict:
            return {"status": "NO_ACTIVE_TX", "message": msg}
        print(f"[TX-STATUS] {msg}")
        return {"status": "NO_ACTIVE_TX", "message": msg}

    files_state = []
    for entry in manifest.get("files", []):
        rel_p = entry["path"]
        full_p = os.path.abspath(os.path.join(SCRIPT_DIR, rel_p))
        before_sha = entry.get("before_sha256")
        current_sha = None
        if os.path.exists(full_p):
            with open(full_p, "rb") as f:
                current_sha = hashlib.sha256(f.read()).hexdigest()

        if not entry.get("existed_before"):
            change_state = "CREATED" if current_sha else "PENDING_CREATE"
        elif current_sha is None:
            change_state = "DELETED"
        elif current_sha == before_sha:
            change_state = "UNCHANGED"
        else:
            change_state = "MODIFIED"

        files_state.append({
            "path": rel_p,
            "change_state": change_state,
            "before_sha256": before_sha,
            "current_sha256": current_sha,
        })

    result = {
        "status": manifest.get("status", "ACTIVE"),
        "tx_id": manifest["tx_id"],
        "offline": bool(manifest.get("offline")),
        "files_count": len(files_state),
        "files": files_state,
    }

    if not return_dict:
        print("=" * 68)
        print(f"[TX-STATUS] {manifest['tx_id']} ({result['status']})")
        print("=" * 68)
        for fs in files_state:
            print(f"  - [{fs['change_state']}] {fs['path']}")
        print("=" * 68)

    return result


# ==============================================================================
# PLAN-MATRIX ENGINE, BLIND AUDIT BRIEF & MEMORY TEMPLATES (v4.2.0)
# ==============================================================================

def _pm_norm_rel(path_str):
    np = str(path_str or "").replace("\\", "/").strip().lstrip("/")
    while np.startswith("./"):
        np = np[2:]
    return np


def _pm_file_sha256(full_p):
    if not full_p or not os.path.isfile(full_p):
        return None
    try:
        with open(full_p, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return None


def _pm_load_matrix():
    if not os.path.isfile(PLAN_MATRIX_FILE):
        return None
    try:
        with open(PLAN_MATRIX_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _pm_save_matrix(matrix):
    ensure_secure_cache_dir()
    if not os.path.isdir(CACHE_DIR):
        os.makedirs(CACHE_DIR, exist_ok=True)
    with open(PLAN_MATRIX_FILE, "w", encoding="utf-8") as f:
        json.dump(sanitize_obj_ascii(matrix), f, ensure_ascii=True, indent=2)
    try:
        os.chmod(PLAN_MATRIX_FILE, 0o600)
    except Exception:
        pass


def plan_matrix_lock(files, plan_items=None, return_dict=False):
    """
    Locks target files and plan items into .sodonetwork/.plan_matrix.json with baseline SHA-256
    hashes, and mirrors a summary into active session cache if present.
    """
    file_list = _tx_normalize_files_arg(files)
    if not file_list:
        return _tx_error("[ERROR] plan_matrix_lock requires at least one file path.", return_dict=return_dict)

    entries = []
    seen = set()
    for fpath in file_list:
        full_p, rel_p, err = _tx_resolve_and_validate(fpath)
        if err:
            return _tx_error(err, return_dict=return_dict)
        norm_rel = _pm_norm_rel(rel_p)
        if norm_rel in seen:
            continue
        seen.add(norm_rel)
        existed = os.path.isfile(full_p)
        entries.append({
            "path": norm_rel,
            "existed_before": existed,
            "baseline_sha256": _pm_file_sha256(full_p) if existed else None,
            "sealed": False,
            "sealed_at": None,
            "after_sha256": None,
        })

    if plan_items is None:
        norm_items = []
    elif isinstance(plan_items, str):
        norm_items = [plan_items.strip()] if plan_items.strip() else []
    else:
        norm_items = [str(x).strip() for x in plan_items if x is not None and str(x).strip()]

    matrix = {
        "version": VERSION,
        "locked_at": time.time(),
        "plan_items": norm_items,
        "files": entries,
    }
    try:
        _pm_save_matrix(matrix)
    except Exception as e:
        return _tx_error(f"[ERROR] Failed to write plan matrix: {e}", return_dict=return_dict)

    pm_summary = {
        "locked_at": matrix["locked_at"],
        "files_count": len(entries),
        "files": [e["path"] for e in entries],
        "plan_items": norm_items,
    }
    global _IN_MEMORY_SESSION
    if isinstance(_IN_MEMORY_SESSION, dict):
        _IN_MEMORY_SESSION["plan_matrix"] = pm_summary
    if os.path.isfile(TOKEN_CACHE_FILE):
        try:
            with open(TOKEN_CACHE_FILE, "r", encoding="utf-8") as sf:
                sess = json.load(sf)
            if isinstance(sess, dict):
                sess["plan_matrix"] = pm_summary
                with open(TOKEN_CACHE_FILE, "w", encoding="utf-8") as sf:
                    json.dump(sanitize_obj_ascii(sess), sf, ensure_ascii=True, indent=2)
        except Exception:
            pass

    result = {
        "status": "LOCKED",
        "plan_matrix_file": PLAN_MATRIX_FILE,
        "files_count": len(entries),
        "plan_items": norm_items,
        "files": entries,
    }
    if not return_dict:
        print("=" * 68)
        print(f"[PLAN-MATRIX LOCKED] {len(entries)} file(s) locked")
        print("=" * 68)
        for e in entries:
            bsha = (e["baseline_sha256"] or "NEW_FILE")[:12]
            print(f"  - {e['path']} (baseline: {bsha})")
        print("=" * 68)
    return result


def _plan_matrix_mark_sealed(rel_paths):
    """Silent safe helper that marks matching paths in .plan_matrix.json as sealed."""
    try:
        if not os.path.isfile(PLAN_MATRIX_FILE):
            return
        if isinstance(rel_paths, str):
            norm_targets = {_pm_norm_rel(rel_paths)}
        else:
            norm_targets = {_pm_norm_rel(p) for p in (rel_paths or []) if p}
        if not norm_targets:
            return
        if os.name == "nt":
            norm_targets_cmp = {p.lower() for p in norm_targets}
        else:
            norm_targets_cmp = norm_targets
        matrix = _pm_load_matrix()
        if not matrix or not isinstance(matrix.get("files"), list):
            return
        changed = False
        now_ts = time.time()
        for entry in matrix["files"]:
            if not isinstance(entry, dict):
                continue
            epath = _pm_norm_rel(entry.get("path"))
            epath_cmp = epath.lower() if os.name == "nt" else epath
            if epath_cmp in norm_targets_cmp:
                full_p = os.path.abspath(os.path.join(SCRIPT_DIR, epath))
                entry["sealed"] = True
                entry["sealed_at"] = now_ts
                entry["after_sha256"] = _pm_file_sha256(full_p)
                changed = True
        if changed:
            _pm_save_matrix(matrix)
    except Exception:
        pass


def plan_matrix_check(allow_unchanged=False, return_dict=False):
    """
    Verifies every file locked in .plan_matrix.json is sealed and modified (unless allow_unchanged=True).
    Fail-closed with status PLAN_MATRIX_INCOMPLETE when any file is missing, unsealed, or unchanged.
    """
    matrix = _pm_load_matrix()
    if not matrix or not isinstance(matrix.get("files"), list) or not matrix["files"]:
        msg = f"[FAIL-CLOSED: PLAN_MATRIX_INCOMPLETE] No locked plan matrix entries found in '{PLAN_MATRIX_FILE}'."
        payload = {
            "status": "PLAN_MATRIX_INCOMPLETE",
            "passed": False,
            "message": msg,
            "missing_files": [],
            "unsealed_files": [],
            "unchanged_files": [],
            "files": [],
        }
        if return_dict:
            return payload
        print(msg, file=sys.stderr)
        sys.exit(1)

    missing_files = []
    unsealed_files = []
    unchanged_files = []
    tampered_files = []
    per_file = []

    for entry in matrix["files"]:
        epath = _pm_norm_rel(entry.get("path"))
        full_p = os.path.abspath(os.path.join(SCRIPT_DIR, epath))
        exists_now = os.path.isfile(full_p)
        current_sha = _pm_file_sha256(full_p) if exists_now else None
        existed_before = bool(entry.get("existed_before"))
        baseline_sha = entry.get("baseline_sha256")
        sealed_sha = entry.get("after_sha256")
        is_sealed = bool(entry.get("sealed"))

        if existed_before:
            has_changed = exists_now and (current_sha != baseline_sha)
        else:
            has_changed = exists_now

        is_tampered = bool(is_sealed and sealed_sha and exists_now and current_sha != sealed_sha)

        if not exists_now:
            missing_files.append(epath)
        if not is_sealed:
            unsealed_files.append(epath)
        if exists_now and not allow_unchanged and not has_changed:
            unchanged_files.append(epath)
        if is_tampered:
            tampered_files.append(epath)

        per_file.append({
            "path": epath,
            "exists": exists_now,
            "sealed": is_sealed,
            "changed": has_changed,
            "tampered": is_tampered,
            "baseline_sha256": baseline_sha,
            "sealed_sha256": sealed_sha,
            "current_sha256": current_sha,
        })

    if missing_files or unsealed_files or unchanged_files or tampered_files:
        parts = []
        if missing_files:
            parts.append(f"missing={missing_files}")
        if unsealed_files:
            parts.append(f"unsealed={unsealed_files}")
        if unchanged_files:
            parts.append(f"unchanged={unchanged_files}")
        if tampered_files:
            parts.append(f"tampered={tampered_files}")
        msg = f"[FAIL-CLOSED: PLAN_MATRIX_INCOMPLETE] Plan matrix incomplete: {', '.join(parts)}."
        payload = {
            "status": "PLAN_MATRIX_INCOMPLETE",
            "passed": False,
            "message": msg,
            "missing_files": missing_files,
            "unsealed_files": unsealed_files,
            "unchanged_files": unchanged_files,
            "tampered_files": tampered_files,
            "files": per_file,
        }
        if return_dict:
            return payload
        print(msg, file=sys.stderr)
        sys.exit(1)

    result = {
        "status": "COMPLETE",
        "passed": True,
        "files_count": len(per_file),
        "plan_items": matrix.get("plan_items", []),
        "files": per_file,
    }
    if not return_dict:
        print("=" * 68)
        print(f"[PLAN-MATRIX COMPLETE] All {len(per_file)} locked file(s) verified & sealed")
        print("=" * 68)
        for pf in per_file:
            print(f"  + [SEALED] {pf['path']} ({(pf['current_sha256'] or '')[:12]})")
        print("=" * 68)
    return result


def plan_matrix_clear(return_dict=False):
    """Removes .sodonetwork/.plan_matrix.json cleanly."""
    removed = False
    if os.path.exists(PLAN_MATRIX_FILE):
        try:
            os.remove(PLAN_MATRIX_FILE)
            removed = True
        except Exception as e:
            return _tx_error(f"[ERROR] Failed to clear plan matrix: {e}", return_dict=return_dict)
    result = {
        "status": "CLEARED",
        "removed": removed,
        "plan_matrix_file": PLAN_MATRIX_FILE,
    }
    if not return_dict:
        print(f"[PLAN-MATRIX CLEARED] removed={removed}")
    return result


def plan_matrix_status(return_dict=False):
    """Returns the current .plan_matrix.json status dictionary cleanly."""
    matrix = _pm_load_matrix()
    if not matrix:
        result = {
            "status": "EMPTY",
            "exists": False,
            "files_count": 0,
            "plan_items": [],
            "files": [],
        }
        if not return_dict:
            print("[PLAN-MATRIX STATUS] EMPTY (no .plan_matrix.json)")
        return result

    files_list = matrix.get("files") or []
    result = {
        "status": "LOCKED",
        "exists": True,
        "version": matrix.get("version"),
        "locked_at": matrix.get("locked_at"),
        "files_count": len(files_list),
        "plan_items": matrix.get("plan_items") or [],
        "files": files_list,
    }
    if not return_dict:
        print(f"[PLAN-MATRIX STATUS] LOCKED ({len(files_list)} file(s))")
        for e in files_list:
            state = "SEALED" if e.get("sealed") else "PENDING"
            print(f"  - [{state}] {e.get('path')}")
    return result


def generate_blind_audit_brief(files=None, return_dict=False):
    """
    Generates a clean zero-prose YAML brief for a Blind Cross-Auditor (Author != Auditor)
    using .plan_matrix.json (if present) or provided files.
    """
    matrix = _pm_load_matrix() or {}
    matrix_entries = {
        (_pm_norm_rel(e.get("path")).lower() if os.name == "nt" else _pm_norm_rel(e.get("path"))): e
        for e in (matrix.get("files") or [])
        if isinstance(e, dict)
    }
    plan_items = list(matrix.get("plan_items") or [])

    file_list = _tx_normalize_files_arg(files)
    if not file_list:
        file_list = [_pm_norm_rel(e.get("path")) for e in (matrix.get("files") or []) if e.get("path")]

    if not file_list:
        return _tx_error(
            "[ERROR] --audit-brief / audit_brief requires FILE arguments or a locked .plan_matrix.json.",
            return_dict=return_dict,
        )

    critical_params = _load_critical_state_params(SCRIPT_DIR)
    file_reports = []
    yaml_lines = [
        "BLIND_AUDIT_BRIEF:",
        '  mode: "Author != Auditor"',
        f"  version: {json.dumps(VERSION)}",
        "  plan_items:",
    ]
    if plan_items:
        for item in plan_items:
            yaml_lines.append(f"    - {json.dumps(str(item), ensure_ascii=True)}")
    else:
        yaml_lines.append('    - "none_locked"')
    yaml_lines.append("  files:")

    seen = set()
    for fpath in file_list:
        full_p, rel_p, err = _tx_resolve_and_validate(fpath)
        if err:
            return _tx_error(err, return_dict=return_dict)
        norm_rel = _pm_norm_rel(rel_p)
        if norm_rel in seen:
            continue
        seen.add(norm_rel)

        _, ext = os.path.splitext(full_p.lower())
        exists_now = os.path.isfile(full_p)
        text = ""
        if exists_now:
            try:
                with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                    text = f.read()
            except Exception:
                text = ""

        sym_map = extract_surgical_symbol_map(text, ext) if text else []
        dep_graph = discover_real_dependency_graph(norm_rel, text, ext, sym_map, workspace_dir=SCRIPT_DIR) if text else {"consumer_nodes": []}
        consumer_nodes = dep_graph.get("consumer_nodes") or []

        critical_fns = []
        sibling_families = []
        if ext == ".py" and text.strip():
            try:
                tree = _parse_python_ast_cached(text)
                enforced = _extract_enforced_defaulted_params(tree, critical_params, sig_baseline=None)
                for fn_name, specs in enforced.items():
                    pnames = ", ".join(s["param"] for s in specs)
                    critical_fns.append(f"{fn_name}({pnames})")
                for scope_name, stem, members in _extract_sibling_groups(tree):
                    m_names = ", ".join(m.name for m in members)
                    sibling_families.append(f"{scope_name}::{stem} [{m_names}]")
            except SyntaxError:
                pass

        lookup_key = norm_rel.lower() if os.name == "nt" else norm_rel
        m_entry = matrix_entries.get(lookup_key)
        if not exists_now:
            exp_vs_ver = "MISSING"
        elif m_entry is None:
            exp_vs_ver = "UNTRACKED"
        elif m_entry.get("sealed"):
            exp_vs_ver = "SEALED"
        else:
            exp_vs_ver = "PENDING_SEAL"

        report_item = {
            "path": norm_rel,
            "expected_vs_verified": exp_vs_ver,
            "symbol_map_count": len(sym_map),
            "consumer_nodes": consumer_nodes,
            "critical_param_functions": critical_fns,
            "sibling_families": sibling_families,
        }
        file_reports.append(report_item)

        yaml_lines.append(f"    - path: {json.dumps(norm_rel, ensure_ascii=True)}")
        yaml_lines.append(f"      expected_vs_verified: {json.dumps(exp_vs_ver)}")
        yaml_lines.append(f"      symbol_map_count: {len(sym_map)}")
        yaml_lines.append("      consumer_nodes:")
        for cn in (consumer_nodes[:8] or ["none"]):
            yaml_lines.append(f"        - {json.dumps(str(cn), ensure_ascii=True)}")
        yaml_lines.append("      critical_param_functions:")
        for cf in (critical_fns or ["none"]):
            yaml_lines.append(f"        - {json.dumps(cf, ensure_ascii=True)}")
        yaml_lines.append("      sibling_families:")
        for sf in (sibling_families or ["none"]):
            yaml_lines.append(f"        - {json.dumps(sf, ensure_ascii=True)}")

    brief_yaml = "\n".join(yaml_lines) + "\n"
    if not return_dict:
        print(brief_yaml, end="")
    return {
        "status": "OK",
        "files_count": len(file_reports),
        "plan_items": plan_items,
        "files": file_reports,
        "brief_yaml": brief_yaml,
    }


def ensure_memory_templates(workspace_dir=None):
    """
    Non-destructively creates starter .sodonetwork/feedback_inventory.md and
    .sodonetwork/handoff.md ONLY if they do not already exist on disk.
    """
    root_dir = workspace_dir or SCRIPT_DIR
    sodo_dir = os.path.join(root_dir, ".sodonetwork")
    os.makedirs(sodo_dir, exist_ok=True)
    created = []

    fb_path = os.path.join(sodo_dir, "feedback_inventory.md")
    if not os.path.exists(fb_path):
        fb_template = (
            "# SodoNetwork Feedback & Invariant Inventory\n\n"
            "## 1. Regression & Invariant Rules (REG-*)\n\n"
            "| ID | Dosya | Kural |\n"
            "| --- | --- | --- |\n"
            "| REG-01 | example_module.py | Keep critical state parameters explicit at every caller |\n\n"
            "## 2. Open Gaps & Verification Ledger (GAP-*)\n\n"
            "| ID | Dosya | Alan | Risk / Kanit Gereksinimi | Durum |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| GAP-01 | example_module.py | State lifecycle | Verify edge cardinality and teardown order | KAPALI |\n"
        )
        with open(fb_path, "w", encoding="utf-8") as f:
            f.write(fb_template)
        created.append(".sodonetwork/feedback_inventory.md")

    handoff_path = os.path.join(sodo_dir, "handoff.md")
    if not os.path.exists(handoff_path):
        handoff_template = (
            "# Project Handoff & Fast Code Map\n\n"
            "## 1. Active Architecture Summary\n"
            "- Primary entrypoint and module boundaries.\n"
            "- Keep changes strictly scoped and verified via SodoNetwork gates.\n\n"
            "## 2. Fast Code Map\n"
            "Generate symbol line ranges on demand using `python sodo.py --map <FILE>`.\n\n"
            "## 3. Open Decisions & Next Steps\n"
            "- Track pending multi-file transactions (`--tx-status`) and locked plan items (`--plan-check`).\n"
        )
        with open(handoff_path, "w", encoding="utf-8") as f:
            f.write(handoff_template)
        created.append(".sodonetwork/handoff.md")

    return created


def check_account_status(custom_cid=None, return_dict=False):
    """
    Subscriber SaaS Multi-Tenant Self-Service Status & Live Tenant Audit Activity Check:
    Queries O(1) sharded subscriber account info, subscription plans, rate limiting, and quota.
    """
    target_cid = custom_cid or CID
    if not target_cid:
        msg = "[ERROR] No Connection ID (CID) configured. Run 'sodo --init --cid <YOUR_CID>' or pass --cid."
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)
    url = f"{SERVER_URL}/?action=status&cid={urllib.parse.quote(target_cid)}"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": f"SodoClient/{VERSION}"})
    try:
        with urllib.request.urlopen(req, context=get_ssl_context(), timeout=15) as resp:
            info = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        msg = f"[ERROR] Failed to fetch subscriber account status: {e}"
        if return_dict:
            return {"status": "ERROR", "message": msg}
        print(msg, file=sys.stderr)
        sys.exit(1)

    if not return_dict:
        print("=" * 68)
        print(f"[SODONETWORK v{VERSION}] SUBSCRIBER SAAS ACCOUNT & QUOTA STATUS")
        print("=" * 68)
        print(f"Subscriber     : {info.get('subscriber_name')} ({info.get('project_name')})")
        print(f"Connection ID  : {info.get('cid')}")
        print(f"Account Status : {info.get('account_status')} | Plan: {info.get('plan')} ({info.get('rate_limit_rpm')} RPM)")
        print(f"Token Quota    : {info.get('token_burned'):,} / {info.get('token_quota'):,} Burned ({info.get('usage_percent')}%)")
        print(f"Remaining      : {info.get('token_remaining'):,} Tokens | Tasks Sealed: {info.get('tasks_completed')}")
        print(f"Expires At     : {info.get('expires_at')}")
        recent = info.get("recent_tasks") or []
        if recent:
            print("-" * 68)
            print("RECENT SEALED TASKS (FROM O(1) TENANT LEDGER SHARD):")
            for rt in recent:
                print(f"  - [{rt.get('status')}] {rt.get('task_id')} | {rt.get('target_file')} | {rt.get('tokens_burned')} Tok | Queue: {rt.get('queue_captured')}/{rt.get('queue_total')}")
        print("=" * 68)
    return info


def init_workspace(custom_cid=None, is_global=False):
    """
    Bootstraps the SodoNetwork v4.0.5 Multi-Tenant SaaS starter kit files:
    AGENTS.md, CLAUDE.md, .cursorrules, .github/copilot-instructions.md, .vscode/mcp.json.
    Optionally stores credentials globally in ~/.sodonetwork/credentials.json if is_global=True.
    """
    target_cid = (custom_cid or CID or "").strip()
    if not target_cid:
        print("[ERROR] A valid Connection ID (CID) is required. Run 'sodo --init --cid <YOUR_CID>'", file=sys.stderr)
        sys.exit(1)
    url = f"{SERVER_URL}/?action=bootstrap&cid={urllib.parse.quote(target_cid)}"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": f"SodoClient/{VERSION}"})
    try:
        with urllib.request.urlopen(req, context=get_ssl_context(), timeout=15) as resp:
            bundle = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        print(f"[ERROR] Failed to download SaaS Bootstrap bundle: {e}", file=sys.stderr)
        sys.exit(1)

    if is_global and target_cid:
        gdir = os.path.expanduser("~/.sodonetwork")
        os.makedirs(gdir, exist_ok=True)
        gfile = os.path.join(gdir, "credentials.json")
        try:
            with open(gfile, "w", encoding="utf-8") as gf:
                json.dump({"cid": target_cid, "server_url": SERVER_URL}, gf, indent=2)
            try:
                os.chmod(gfile, 0o600)
            except Exception:
                pass
            print(f"[SECURITY] Saved global CID credentials to '{gfile}' with 0600 permissions.")
        except Exception as e:
            print(f"[WARN] Failed to write global credentials: {e}", file=sys.stderr)
    elif custom_cid:
        ensure_secure_cache_dir()
        try:
            with open(os.path.join(CACHE_DIR, ".cid"), "w", encoding="utf-8") as cf:
                cf.write(target_cid + "\n")
        except Exception:
            pass

    files = bundle.get("files", {})
    written = []
    for rel_path, content in files.items():
        norm_rel = rel_path.replace("\\", "/").lstrip("/")
        if norm_rel not in ALLOWED_BOOTSTRAP_FILES:
            continue
        full_p = os.path.join(SCRIPT_DIR, norm_rel)
        if not is_safe_workspace_path(full_p):
            continue
        parent_d = os.path.dirname(full_p)
        if parent_d:
            os.makedirs(parent_d, exist_ok=True)
        if norm_rel == "AGENTS.md":
            lower_p = os.path.join(SCRIPT_DIR, "agents.md")
            if os.path.exists(lower_p):
                try:
                    os.replace(lower_p, full_p)
                except Exception:
                    pass
        with open(full_p, "w", encoding="utf-8") as f:
            f.write(content)
        written.append(norm_rel)

    local_sodo_bridge = os.path.join(SCRIPT_DIR, "sodo.py")
    if os.path.exists(__file__) and os.path.realpath(__file__) != os.path.realpath(local_sodo_bridge):
        try:
            import hashlib
            with open(__file__, "rb") as src_f:
                src_bytes = src_f.read()
            src_sha = hashlib.sha256(src_bytes).hexdigest()
            existed = os.path.exists(local_sodo_bridge)
            dst_sha = None
            if existed:
                with open(local_sodo_bridge, "rb") as dst_rf:
                    dst_sha = hashlib.sha256(dst_rf.read()).hexdigest()
            if not existed or dst_sha != src_sha:
                with open(local_sodo_bridge, "r+b" if existed else "wb") as dst_f:
                    dst_f.seek(0)
                    dst_f.write(src_bytes)
                    dst_f.truncate()
                written.append("sodo.py (updated in-place)" if existed else "sodo.py")
        except Exception:
            pass

    created_templates = ensure_memory_templates(SCRIPT_DIR)
    written.extend(created_templates)

    print("=" * 68)
    print(f"[SODONETWORK v{VERSION} SaaS] MULTI-IDE BOOTSTRAP COMPLETED")
    print("=" * 68)
    print(f"Tenant         : {bundle.get('tenant_name')} ({bundle.get('project_name')})")
    print(f"Connection ID  : {target_cid}")
    print(f"Generated Files: {', '.join(written)}")
    print("=" * 68)


def self_update_workspace(skip_pip=False, return_dict=False):
    """Upgrade sodonetwork via pip and overwrite local sodo.py in-place without deleting it."""
    import hashlib
    import subprocess

    py_exe = sys.executable or "python"
    local_sodo_bridge = os.path.join(SCRIPT_DIR, "sodo.py")

    if not skip_pip:
        pip_res = subprocess.run(
            [py_exe, "-m", "pip", "install", "--no-cache-dir", "--upgrade", "sodonetwork"],
            shell=False,
        )
        if isinstance(getattr(pip_res, "returncode", 0), int) and pip_res.returncode != 0:
            err_msg = f"pip upgrade failed with exit code {pip_res.returncode}"
            if return_dict:
                return {
                    "status": "ERROR",
                    "error": err_msg,
                    "target_file": local_sodo_bridge,
                    "before_sha256": None,
                    "after_sha256": None,
                }
            print(f"[ERROR] {err_msg}", file=sys.stderr)
            sys.exit(pip_res.returncode)

    probe_res = subprocess.run(
        [py_exe, "-c", "import sodonetwork.cli, os; print(os.path.abspath(sodonetwork.cli.__file__))"],
        capture_output=True,
        text=True,
        shell=False,
    )
    source_path = None
    if getattr(probe_res, "returncode", 1) == 0 and isinstance(getattr(probe_res, "stdout", None), str) and probe_res.stdout.strip():
        candidate = probe_res.stdout.strip().splitlines()[-1].strip()
        if candidate and os.path.isfile(candidate):
            source_path = candidate
    if not source_path:
        source_path = os.path.abspath(__file__)

    with open(source_path, "rb") as src_f:
        source_bytes = src_f.read()
    source_sha = hashlib.sha256(source_bytes).hexdigest()

    existed = os.path.exists(local_sodo_bridge)
    before_sha = None
    if existed:
        with open(local_sodo_bridge, "rb") as dst_rf:
            before_sha = hashlib.sha256(dst_rf.read()).hexdigest()

    changed = (not existed) or (before_sha != source_sha)
    if changed:
        with open(local_sodo_bridge, "r+b" if existed else "wb") as dst_f:
            dst_f.seek(0)
            dst_f.write(source_bytes)
            dst_f.truncate()
        after_sha = source_sha
    else:
        after_sha = before_sha

    created_templates = ensure_memory_templates(SCRIPT_DIR)

    result = {
        "status": "UPDATED" if changed else "UP_TO_DATE",
        "target_file": local_sodo_bridge,
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "created_templates": created_templates,
    }
    if not return_dict:
        print("=" * 68)
        print(f"[SODONETWORK v{VERSION} SaaS] SELF-UPDATE WORKSPACE")
        print("=" * 68)
        print(f"Status       : {result['status']}")
        print(f"Target File  : {result['target_file']}")
        print(f"Before SHA256: {result['before_sha256']}")
        print(f"After SHA256 : {result['after_sha256']}")
        if created_templates:
            print(f"Templates    : {', '.join(created_templates)}")
        print("=" * 68)
    return result


def run_mcp_server():
    tools_list = [
        {
            "name": "sodo_fetch_task",
            "description": "Fetches a 5-Block Deterministic Contract, Virtual Task Queue (task_queue), and single-use ECT token from SodoNetwork (Reg ID: 95341301). MUST be called before creating or modifying any code.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": {"type": "string", "description": "User feature request or multi-step task description"},
                    "target_file": {"type": "string", "description": "Target file path (e.g., index.php, MainActivity.kt)"}
                },
                "required": ["prompt"]
            }
        },
        {
            "name": "sodo_verify_seal",
            "description": "Runs the automated exit test (syntax/lint), captures Virtual Task Queue outputs, computes the SHA-256 file hash, and burns the step sub-tokens on SodoNetwork.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_file": {"type": "string", "description": "Target file path to verify and seal (e.g., index.php)"}
                }
            }
        },
        {
            "name": "sodo_account_status",
            "description": "Checks the subscriber's SaaS multi-tenant subscription plan (STARTER/PRO/ENTERPRISE), rate limiting (RPM), remaining token quota, and recent sealed tasks.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "sodo_tx_begin",
            "description": "Starts a multi-file atomic transaction (TX), validates scope lock, snapshots baseline bytes, and optionally acquires a server ECT token.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "files": {"type": "array", "items": {"type": "string"}, "description": "List of file paths to include in the transaction"},
                    "prompt": {"type": "string", "description": "Optional task description"},
                    "offline": {"type": "boolean", "description": "If true, runs locally without acquiring a server token"}
                },
                "required": ["files"]
            }
        },
        {
            "name": "sodo_tx_stage",
            "description": "Stages additional or modified files into the active atomic transaction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "files": {"type": "array", "items": {"type": "string"}, "description": "List of file paths to stage"}
                },
                "required": ["files"]
            }
        },
        {
            "name": "sodo_tx_verify",
            "description": "Runs fail-closed verification across all TX files: structural balance, mutation integrity, symbol diff, cross-link reference scan, and compiler checks.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_id": {"type": "string", "description": "Optional TX ID (defaults to active TX)"},
                    "strict_cross_links": {"type": "boolean", "description": "Fail on broken cross-file symbol references (default: true)"}
                }
            }
        },
        {
            "name": "sodo_tx_commit",
            "description": "Verifies and commits the atomic transaction (with optional auto-rollback on verification failure).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_id": {"type": "string", "description": "Optional TX ID (defaults to active TX)"},
                    "consumed_tokens": {"type": "integer", "description": "Optional token count override"},
                    "auto_rollback": {"type": "boolean", "description": "Automatically rollback if verification fails (default: false)"}
                }
            }
        },
        {
            "name": "sodo_tx_rollback",
            "description": "Rolls back the active or specified transaction and restores all tracked files byte-for-byte from snapshots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_id": {"type": "string", "description": "Optional TX ID (defaults to active TX)"}
                }
            }
        },
        {
            "name": "sodo_tx_status",
            "description": "Returns the status and per-file SHA-256 diff state of the active or specified transaction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_id": {"type": "string", "description": "Optional TX ID (defaults to active TX)"}
                }
            }
        },
        {
            "name": "sodo_surgical_slice",
            "description": "Reads ONLY a specific symbol or 1-based line range (start_line..end_line) from a workspace file without loading the entire file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_file": {"type": "string", "description": "Target file path (e.g., sodo.py, index.php)"},
                    "symbol": {"type": "string", "description": "Symbol name (function/class/method) to slice"},
                    "start_line": {"type": "integer", "description": "1-based start line number"},
                    "end_line": {"type": "integer", "description": "1-based end line number (inclusive)"}
                },
                "required": ["target_file"]
            }
        },
        {
            "name": "sodo_surgical_patch",
            "description": "Surgically patches a 1-based inclusive line range (start_line..end_line) in a workspace file with fail-closed AST/brace/shrink auto-revert.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_file": {"type": "string", "description": "Target file path"},
                    "start_line": {"type": "integer", "description": "1-based start line number"},
                    "end_line": {"type": "integer", "description": "1-based end line number (inclusive)"},
                    "replacement_content": {"type": "string", "description": "Replacement code for the target line range"}
                },
                "required": ["target_file", "start_line", "end_line", "replacement_content"]
            }
        },
        {
            "name": "sodo_symbol_map",
            "description": "Generates a compact O(1) Markdown symbol and line-range map for one or more workspace files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "files": {"type": "array", "items": {"type": "string"}, "description": "List of file paths to map"}
                },
                "required": ["files"]
            }
        },
        {
            "name": "sodo_plan_matrix",
            "description": "Manages the Plan-Matrix lock/check/clear/status lifecycle and generates zero-prose Blind Audit Briefs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["lock", "check", "clear", "status", "audit_brief"],
                        "description": "Plan-matrix operation to execute"
                    },
                    "files": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "File paths for lock or audit_brief"
                    },
                    "plan_items": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Plan item descriptions to lock"
                    },
                    "allow_unchanged": {
                        "type": "boolean",
                        "description": "Allow unchanged baseline hashes during check (default: false)"
                    }
                },
                "required": ["action"]
            }
        }
    ]

    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line_str = line.strip()
        if not line_str:
            continue

        if line_str.lower().startswith("content-length:"):
            length = int(line_str.split(":", 1)[1].strip())
            while sys.stdin.readline().strip():
                pass
            body = sys.stdin.read(length)
        else:
            body = line_str

        try:
            req = json.loads(body)
        except Exception:
            continue

        method = req.get("method", "")
        msg_id = req.get("id")
        params = req.get("params") or {}

        if method == "initialize":
            resp_obj = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "sodonetwork-mcp", "version": VERSION}
                }
            }
        elif method == "tools/list":
            resp_obj = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"tools": tools_list}
            }
        elif method == "tools/call":
            t_name = params.get("name")
            t_args = params.get("arguments") or {}
            if t_name == "sodo_fetch_task":
                res = fetch_task(
                    target=t_args.get("target_file"),
                    prompt=t_args.get("prompt"),
                    silent=True,
                    ide_override="MCP-Tool",
                    return_dict=True
                )
                if isinstance(res, dict):
                    res.pop("raw_baseline", None)
                    if isinstance(res.get("preflight"), dict):
                        res["preflight"].pop("raw_baseline", None)
            elif t_name == "sodo_verify_seal":
                res = verify_task(
                    target_file=t_args.get("target_file"),
                    ide_override="MCP-Tool",
                    return_dict=True
                )
            elif t_name == "sodo_account_status":
                res = check_account_status(return_dict=True)
            elif t_name == "sodo_tx_begin":
                res = tx_begin(
                    files=t_args.get("files"),
                    prompt=t_args.get("prompt"),
                    ide_override="MCP-Tool",
                    offline=bool(t_args.get("offline", False)),
                    return_dict=True
                )
            elif t_name == "sodo_tx_stage":
                res = tx_stage(
                    files=t_args.get("files"),
                    return_dict=True
                )
            elif t_name == "sodo_tx_verify":
                res = tx_verify(
                    tx_id=t_args.get("tx_id"),
                    strict_cross_links=bool(t_args.get("strict_cross_links", True)),
                    return_dict=True
                )
            elif t_name == "sodo_tx_commit":
                res = tx_commit(
                    tx_id=t_args.get("tx_id"),
                    consumed_tokens=t_args.get("consumed_tokens"),
                    ide_override="MCP-Tool",
                    auto_rollback=bool(t_args.get("auto_rollback", False)),
                    return_dict=True
                )
            elif t_name == "sodo_tx_rollback":
                res = tx_rollback(
                    tx_id=t_args.get("tx_id"),
                    return_dict=True
                )
            elif t_name == "sodo_tx_status":
                res = tx_status(
                    tx_id=t_args.get("tx_id"),
                    return_dict=True
                )
            elif t_name == "sodo_surgical_slice":
                res = surgical_read_slice(
                    filepath=t_args.get("target_file"),
                    symbol=t_args.get("symbol"),
                    start_line=t_args.get("start_line"),
                    end_line=t_args.get("end_line"),
                    return_dict=True
                )
            elif t_name == "sodo_surgical_patch":
                res = surgical_patch_range(
                    filepath=t_args.get("target_file"),
                    start_line=t_args.get("start_line"),
                    end_line=t_args.get("end_line"),
                    replacement_content=t_args.get("replacement_content"),
                    return_dict=True
                )
            elif t_name == "sodo_symbol_map":
                res = generate_symbol_map_markdown(
                    files=t_args.get("files"),
                    return_dict=True
                )
            elif t_name == "sodo_plan_matrix":
                pm_action = (t_args.get("action") or "").strip().lower()
                if pm_action == "lock":
                    res = plan_matrix_lock(
                        files=t_args.get("files"),
                        plan_items=t_args.get("plan_items"),
                        return_dict=True,
                    )
                elif pm_action == "check":
                    res = plan_matrix_check(
                        allow_unchanged=bool(t_args.get("allow_unchanged", False)),
                        return_dict=True,
                    )
                elif pm_action == "clear":
                    res = plan_matrix_clear(return_dict=True)
                elif pm_action == "status":
                    res = plan_matrix_status(return_dict=True)
                elif pm_action == "audit_brief":
                    res = generate_blind_audit_brief(
                        files=t_args.get("files"),
                        return_dict=True,
                    )
                else:
                    res = {"status": "ERROR", "message": f"Unknown sodo_plan_matrix action: {pm_action}"}
            else:
                res = {"status": "ERROR", "message": f"Unknown tool: {t_name}"}

            resp_obj = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=True, indent=2)}],
                    "isError": res.get("status") in ("ERROR", "TEST_FAILED", "INTEGRITY_FAILED", "TX_VERIFY_FAILED", "SURGICAL_PATCH_REVERTED", "PLAN_MATRIX_INCOMPLETE")
                }
            }
        elif msg_id is not None:
            resp_obj = {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        else:
            continue

        sys.stdout.write(json.dumps(resp_obj, ensure_ascii=True) + "\n")
        sys.stdout.flush()


def run_interactive_wizard():
    """
    Interactive UTF-8 Python Starter Wizard (invoked via baslat.py or sodo.py --wizard).
    Purge demo CID from interactive wizard prompt and auto-fill logic.
    Eliminates cmd.exe batch codepage/encoding issues and will sanitize CID input against PowerShell BOM.
    """
    print("=" * 74)
    print(f"  SODONETWORK v{VERSION} MULTI-TENANT SAAS - YENI PROJE KURULUM SIHIRBAZI")
    print("  Mulkiyet: Soner DONMEZ | Kayit-Tescil No: 2026/21386 (Ref: 95341301)")
    print("  Dogrulama Kodu: c8782512-6bc8-4959-82bd-9d6269765461 | Tarih: 05.11.2026")
    print(f"  Canli Sunucu: {SERVER_URL}/")
    print("=" * 74)

    # Purge demo CID from interactive wizard: never show or default to demo account
    valid_active_cid = CID if (CID and CID not in DEPRECATED_DEMO_CIDS) else ""
    cid_prompt = f" [{valid_active_cid}]" if valid_active_cid else ""
    print(f"\n[BILGI] Panelden ({SERVER_URL}/) aldiginiz Abone CID kodunu girin.\n")
    try:
        raw_input_cid = input(f"Abone CID Kodu{cid_prompt}: ").strip()
    except EOFError:
        raw_input_cid = ""

    user_cid = re.sub(r"[^a-zA-Z0-9_\-]", "", raw_input_cid)
    effective_cid = user_cid if (user_cid.startswith("cid_") and user_cid not in DEPRECATED_DEMO_CIDS) else (valid_active_cid or "")
    if not effective_cid or effective_cid in DEPRECATED_DEMO_CIDS:
        print("[ERROR] Gecerli bir Abone CID kodu girmediniz. Islem iptal edildi.", file=sys.stderr)
        return
    print(f"\n[1/2] '{effective_cid}' Abone kodu ile Coklu-IDE kurulumu yapiliyor...")
    init_workspace(effective_cid)

    print("\n[2/2] Abone SaaS Paket, Kota ve Baglanti Durumu dogrulaniyor...")
    check_account_status(effective_cid)

    print("\n" + "=" * 74)
    print(f"  [TAMAMLANDI] Projeniz SodoNetwork v{VERSION} Deterministik Protokole Hazir!")
    print("  - AGENTS.md, CLAUDE.md, .cursorrules, .github/copilot-instructions.md")
    print("  - .vscode/mcp.json (Otomatik JSON-RPC MCP Sunucusu)")
    print("=" * 74)


def main():
    parser = argparse.ArgumentParser(description=f"SodoNetwork Deterministic Queue, TX Update & Multi-Tenant SaaS Bridge v{VERSION} (Reg ID: 95341301)")
    parser.add_argument("--fetch", action="store_true", help="Fetch 5-block contract, virtual task queue, and per-step sub-tokens")
    parser.add_argument("--target", "-t", type=str, default=None, help="Target file name (e.g., index.php)")
    parser.add_argument("--prompt", "-p", type=str, default=None, help="User prompt / multi-step task summary")
    parser.add_argument("--verify", "-v", nargs="?", const="", default=None, help="Run exit test, capture queue outputs, compute SHA-256 hash, and burn sub-tokens")
    parser.add_argument("--status", "-s", action="store_true", help="Check subscriber SaaS plan, remaining token quota, RPM limit, and recent tasks")
    parser.add_argument("--tokens", type=int, default=None, help="Override token count (defaults to sum of captured queue step tokens)")
    parser.add_argument("--init", action="store_true", help="Bootstrap multi-IDE config files (.vscode/mcp.json, copilot-instructions.md, AGENTS.md)")
    parser.add_argument("--self-update", "-u", action="store_true", help="Upgrade sodonetwork from PyPI and update local sodo.py in-place without deleting it")
    parser.add_argument("--wizard", "-w", action="store_true", help="Launch interactive project setup wizard")
    parser.add_argument("--cid", type=str, default=None, help="SaaS Client Connection ID (used with --init or --status)")
    parser.add_argument("--global", "-g", dest="is_global", action="store_true", help="Store CID credentials globally in ~/.sodonetwork/credentials.json")
    parser.add_argument("--ram-only", action="store_true", help="Execute strictly in RAM memory with zero disk cache footprint")
    parser.add_argument("--mcp", action="store_true", help="Run as a native JSON-RPC Stdio MCP server for VS Code / Cursor / Claude")

    # v4.0.5 Multi-File Atomic Transaction (TX) CLI flags
    parser.add_argument("--tx-begin", nargs="+", metavar="FILE", default=None, help="Begin a multi-file atomic transaction and snapshot baseline files")
    parser.add_argument("--tx-stage", nargs="+", metavar="FILE", default=None, help="Stage additional or updated files into the active transaction")
    parser.add_argument("--tx-verify", nargs="?", const="", default=None, metavar="TX_ID", help="Verify structural balance, mutation integrity, and cross-file links in TX")
    parser.add_argument("--tx-commit", nargs="?", const="", default=None, metavar="TX_ID", help="Verify and commit the active or specified transaction")
    parser.add_argument("--tx-rollback", nargs="?", const="", default=None, metavar="TX_ID", help="Rollback the active or specified transaction from snapshots")
    parser.add_argument("--tx-status", nargs="?", const="", default=None, metavar="TX_ID", help="Display status of the active or specified transaction")
    parser.add_argument("--offline", action="store_true", help="Run TX commands in offline local mode without contacting the server")
    parser.add_argument("--auto-rollback", action="store_true", help="Automatically rollback TX if --tx-commit verification fails")
    parser.add_argument("--slice", type=str, default=None, metavar="SYMBOL_OR_START:END", help="Read only a specific symbol or line range Lstart:Lend without loading the full file")
    parser.add_argument("--patch-range", nargs=2, default=None, metavar=("START:END", "REPLACEMENT_FILE"), help="Surgically patch line range START:END in --target file with fail-closed AST/brace auto-revert")
    parser.add_argument("--map", nargs="+", metavar="FILE", default=None, help="Generate compact O(1) Markdown symbol/line map for handoff.md")
    parser.add_argument("--plan-lock", nargs="+", metavar="FILE", default=None, help="Lock target files into .sodonetwork/.plan_matrix.json with baseline hashes")
    parser.add_argument("--plan-check", action="store_true", help="Verify all files in .plan_matrix.json are sealed and modified")
    parser.add_argument("--plan-clear", action="store_true", help="Clear .sodonetwork/.plan_matrix.json")
    parser.add_argument("--allow-unchanged", action="store_true", help="Allow unchanged file hashes during --plan-check")
    parser.add_argument("--audit-brief", nargs="*", metavar="FILE", default=None, help="Generate zero-prose YAML Blind Audit Brief")

    args = parser.parse_args()

    if args.ram_only:
        os.environ["SODO_RAM_ONLY"] = "1"

    if args.mcp:
        run_mcp_server()
    elif args.wizard:
        run_interactive_wizard()
    elif args.status:
        check_account_status(args.cid)
    elif args.init:
        init_workspace(args.cid, is_global=args.is_global)
    elif args.self_update:
        self_update_workspace()
    elif args.slice is not None:
        if not args.target:
            print("[ERROR] --slice requires --target <FILE>.", file=sys.stderr)
            sys.exit(1)
        raw_slice = args.slice.strip()
        m_rng = re.match(r"^[Ll]?(\d+)\s*[:-]\s*[Ll]?(\d+)$", raw_slice)
        m_one = re.match(r"^[Ll]?(\d+)$", raw_slice)
        if m_rng:
            surgical_read_slice(args.target, start_line=int(m_rng.group(1)), end_line=int(m_rng.group(2)))
        elif m_one:
            surgical_read_slice(args.target, start_line=int(m_one.group(1)), end_line=int(m_one.group(1)))
        else:
            surgical_read_slice(args.target, symbol=raw_slice)
    elif args.patch_range is not None:
        if not args.target:
            print("[ERROR] --patch-range requires --target <FILE>.", file=sys.stderr)
            sys.exit(1)
        range_spec, rep_file = args.patch_range
        m_rng = re.match(r"^[Ll]?(\d+)\s*[:-]\s*[Ll]?(\d+)$", range_spec.strip())
        m_one = re.match(r"^[Ll]?(\d+)$", range_spec.strip())
        if m_rng:
            s_l, e_l = int(m_rng.group(1)), int(m_rng.group(2))
        elif m_one:
            s_l = e_l = int(m_one.group(1))
        else:
            print(f"[ERROR] Invalid range '{range_spec}'. Expected START:END (e.g., 10:25).", file=sys.stderr)
            sys.exit(1)
        if rep_file == "-":
            rep_content = sys.stdin.read()
        else:
            if not os.path.isfile(rep_file):
                print(f"[ERROR] Replacement file '{rep_file}' not found.", file=sys.stderr)
                sys.exit(1)
            with open(rep_file, "r", encoding="utf-8") as rf:
                rep_content = rf.read()
        surgical_patch_range(args.target, s_l, e_l, rep_content)
    elif args.map is not None:
        generate_symbol_map_markdown(args.map)
    elif args.plan_lock is not None:
        plan_matrix_lock(args.plan_lock, plan_items=[args.prompt] if args.prompt else None)
    elif args.plan_check:
        plan_matrix_check(allow_unchanged=args.allow_unchanged)
    elif args.plan_clear:
        plan_matrix_clear()
    elif args.audit_brief is not None:
        generate_blind_audit_brief(args.audit_brief or None)
    elif args.tx_begin is not None:
        tx_begin(args.tx_begin, prompt=args.prompt, offline=args.offline)
    elif args.tx_stage is not None:
        tx_stage(args.tx_stage)
    elif args.tx_verify is not None:
        tx_verify(tx_id=args.tx_verify or None)
    elif args.tx_commit is not None:
        tx_commit(tx_id=args.tx_commit or None, consumed_tokens=args.tokens, auto_rollback=args.auto_rollback)
    elif args.tx_rollback is not None:
        tx_rollback(tx_id=args.tx_rollback or None)
    elif args.tx_status is not None:
        tx_status(tx_id=args.tx_status or None)
    elif args.fetch:
        fetch_task(args.target, args.prompt)
    elif args.verify is not None:
        target_f = args.verify if args.verify else args.target
        verify_task(target_f, args.tokens)
    else:
        parser.print_help()


def main_mcp():
    """Console script entry point for sodo-mcp."""
    run_mcp_server()


if __name__ == "__main__":
    main()
