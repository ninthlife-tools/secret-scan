#!/usr/bin/env python3
"""secret-scan: find accidentally committed secrets before they cost you money.

Zero dependencies. Scans files for high-signal secret patterns, prints
path:line findings, and exits 1 when anything is found (CI-friendly).

Usage:
    python3 secret_scan.py [path] [--json] [--format sarif] [--exclude DIR ...]
    python3 secret_scan.py [path] --history [--history-max-commits N]
    python3 secret_scan.py [path] --staged
    python3 secret_scan.py --install-hook [path]
    python3 secret_scan.py --write-baseline baseline.json
    python3 secret_scan.py --baseline baseline.json
"""

import argparse
import hashlib
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

VERSION = "0.3.0"

PATTERNS = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github-fine-grained-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-live-key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b")),
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    (
        "generic-secret-assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|password)\b"
            r"\s*[:=]\s*[\"'][^\"'\s]{12,}[\"']"
        ),
    ),
]

DEFAULT_EXCLUDES = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
MAX_FILE_BYTES = 1_000_000
SUPPRESSION_MARKER = "secret-scan:ignore"
DEFAULT_HISTORY_MAX_COMMITS = 500
HOOK_MARKER = "# secret-scan pre-commit hook (secret_scan.py --staged)"


def iter_files(root: Path, excludes: set):
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if set(path.parts) & excludes:
            continue
        yield path


def scan_file(path: Path, root: Path) -> list:
    findings = []
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return findings
        text = path.read_text(errors="ignore")
    except OSError:
        return findings
    for lineno, line in enumerate(text.splitlines(), start=1):
        if SUPPRESSION_MARKER in line:
            continue
        for rule_name, pattern in PATTERNS:
            if pattern.search(line):
                findings.append({
                    "file": str(path.relative_to(root)),
                    "line": lineno,
                    "rule": rule_name,
                    "line_sha256": hashlib.sha256(line.encode("utf-8")).hexdigest(),
                })
    return findings


def scan(root: Path, excludes: set) -> list:
    findings = []
    for path in iter_files(root, excludes):
        findings.extend(scan_file(path, root))
    return findings


def is_git_repo(root: Path) -> bool:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
        )
    except OSError:
        return False
    return result.returncode == 0 and result.stdout.strip() == "true"


def git_show_prefix(root: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--show-prefix"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise ValueError(f"git rev-parse failed: {result.stderr.strip()}")
    return result.stdout.strip()


def list_commits(root: Path, max_commits: int) -> list:
    result = subprocess.run(
        ["git", "-C", str(root), "rev-list", "--all", f"--max-count={max_commits}"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise ValueError(f"git rev-list failed: {result.stderr.strip()}")
    return [line for line in result.stdout.splitlines() if line]


def scan_commit(root: Path, full_hash: str, short_hash: str, prefix: str, excludes: set) -> list:
    result = subprocess.run(
        ["git", "-C", str(root), "grep", "-I", "-n", "-e", "^", full_hash, "--", "."],
        capture_output=True,
        text=True,
        errors="ignore",
    )
    if result.returncode not in (0, 1):
        raise ValueError(f"git grep failed at commit {short_hash}: {result.stderr.strip()}")
    findings = []
    for output_line in result.stdout.splitlines():
        parts = output_line.split(":", 3)
        if len(parts) < 4 or not parts[2].isdigit():
            continue
        file_path, lineno, line = parts[1], int(parts[2]), parts[3]
        if prefix and file_path.startswith(prefix):
            file_path = file_path[len(prefix):]
        if set(Path(file_path).parts) & excludes:
            continue
        if SUPPRESSION_MARKER in line:
            continue
        for rule_name, pattern in PATTERNS:
            if pattern.search(line):
                findings.append({
                    "file": file_path,
                    "line": lineno,
                    "rule": rule_name,
                    "line_sha256": hashlib.sha256(line.encode("utf-8")).hexdigest(),
                    "commit": short_hash,
                })
    return findings


def scan_history(root: Path, max_commits: int, excludes: set) -> list:
    prefix = git_show_prefix(root)
    findings = []
    seen = set()
    for full_hash in list_commits(root, max_commits):
        for finding in scan_commit(root, full_hash, full_hash[:7], prefix, excludes):
            key = (finding["file"], finding["rule"], finding["line_sha256"])
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    return findings


def staged_diff(root: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), "diff", "--cached", "--unified=0", "--no-color"],
        capture_output=True,
        text=True,
        errors="ignore",
    )
    if result.returncode != 0:
        raise ValueError(f"git diff --cached failed: {result.stderr.strip()}")
    return result.stdout


def unquote_git_path(path: str) -> str:
    # git C-quotes paths containing quotes, control chars, or non-ASCII bytes
    # (core.quotePath): "b/pa\303\244th". Decode back to the real path.
    if len(path) < 2 or not path.startswith('"'):
        return path
    escapes = {'"': '"', "\\": "\\", "n": "\n", "t": "\t"}
    raw = bytearray()
    i = 1
    while i < len(path) - 1:
        char = path[i]
        if char == "\\" and i + 1 < len(path) - 1:
            nxt = path[i + 1]
            if nxt in "01234567":
                raw.append(int(path[i + 1 : i + 4], 8))
                i += 4
            else:
                raw.extend(escapes.get(nxt, nxt).encode("utf-8"))
                i += 2
        else:
            raw.extend(char.encode("utf-8"))
            i += 1
    return raw.decode("utf-8", errors="replace")


def scan_staged_diff(diff_text: str, prefix: str, excludes: set) -> list:
    findings = []
    file_path = None
    lineno = None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            target = unquote_git_path(line[4:])
            if target == "/dev/null":
                file_path = None
                continue
            target = target[2:] if target.startswith("b/") else target
            if prefix and target.startswith(prefix):
                target = target[len(prefix):]
            file_path = None if set(Path(target).parts) & excludes else target
        elif line.startswith("@@ "):
            match = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
            lineno = int(match.group(1)) if match else None
        elif line.startswith("+"):
            if file_path is not None and lineno is not None:
                content = line[1:]
                if SUPPRESSION_MARKER not in content:
                    for rule_name, pattern in PATTERNS:
                        if pattern.search(content):
                            findings.append({
                                "file": file_path,
                                "line": lineno,
                                "rule": rule_name,
                                "line_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
                            })
            if lineno is not None:
                lineno += 1
        elif line.startswith(" ") and lineno is not None:
            lineno += 1
    return findings


def install_hook(repo: Path) -> int:
    result = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--git-path", "hooks"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(f"error: not a git repository (or git missing): {repo}", file=sys.stderr)
        return 2
    hooks_dir = Path(result.stdout.strip())
    if not hooks_dir.is_absolute():
        hooks_dir = repo / hooks_dir
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"
    command = f"python3 {shlex.quote(str(Path(__file__).resolve()))} --staged || exit 1"
    if hook_path.exists():
        content = hook_path.read_text(errors="ignore")
        if HOOK_MARKER in content:
            print(f"secret-scan hook already present in {hook_path}; nothing to do")
            return 0
        separator = "" if content.endswith("\n") else "\n"
        with hook_path.open("a") as handle:
            handle.write(f"{separator}\n{HOOK_MARKER}\n{command}\n")
        print(f"appended secret-scan hook to existing {hook_path}")
        if not hook_path.stat().st_mode & 0o111:
            hook_path.chmod(hook_path.stat().st_mode | 0o111)
            print(f"made {hook_path} executable")
    else:
        hook_path.write_text(f"#!/bin/sh\n\n{HOOK_MARKER}\n{command}\n")
        hook_path.chmod(0o755)
        print(f"created executable hook {hook_path}")
    return 0


def write_baseline(findings: list, path: Path) -> None:
    entries = [
        {"file": finding["file"], "rule": finding["rule"], "line_sha256": finding["line_sha256"]}
        for finding in findings
    ]
    path.write_text(json.dumps(entries, indent=2) + "\n")


def load_baseline(path: Path) -> set:
    try:
        entries = json.loads(path.read_text())
        return {(entry["file"], entry["rule"], entry["line_sha256"]) for entry in entries}
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise ValueError(f"cannot load baseline {path}: {exc}") from exc


def sarif_result(finding: dict) -> dict:
    message = f"potential secret detected: {finding['rule']}"
    if "commit" in finding:
        message += f" (commit {finding['commit']})"
    result = {
        "ruleId": finding["rule"],
        "level": "warning",
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding["file"]},
                    "region": {"startLine": finding["line"]},
                }
            }
        ],
    }
    if "commit" in finding:
        result["properties"] = {"commit": finding["commit"]}
    return result


def to_sarif(findings: list) -> dict:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secret-scan",
                        "version": VERSION,
                        "rules": [{"id": rule_name} for rule_name, _ in PATTERNS],
                    }
                },
                "results": [sarif_result(finding) for finding in findings],
            }
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path", nargs="?", default=".", help="directory to scan (default: current directory)")
    parser.add_argument("--json", action="store_true", help="emit findings as JSON")
    parser.add_argument("--format", choices=["text", "sarif"], default="text", help="output format (default: text)")
    parser.add_argument("--exclude", action="append", default=[], help="extra directory name to skip (repeatable)")
    parser.add_argument("--baseline", metavar="PATH", help="suppress findings present in a baseline JSON file")
    parser.add_argument("--write-baseline", metavar="PATH", help="write current findings to PATH as a baseline JSON file")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--history", action="store_true", help="also scan git history (all committed file versions)")
    modes.add_argument("--staged", action="store_true", help="scan only git-staged changes (added lines in the index)")
    parser.add_argument(
        "--history-max-commits",
        type=int,
        default=DEFAULT_HISTORY_MAX_COMMITS,
        metavar="N",
        help=f"cap history scan to the newest N commits (default: {DEFAULT_HISTORY_MAX_COMMITS})",
    )
    parser.add_argument(
        "--install-hook",
        nargs="?",
        const=".",
        metavar="PATH",
        help="install a pre-commit hook running --staged into the repo at PATH (default: current directory)",
    )
    args = parser.parse_args(argv)

    if args.install_hook is not None:
        return install_hook(Path(args.install_hook).resolve())

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2

    excludes = DEFAULT_EXCLUDES | set(args.exclude)
    if args.staged:
        if not is_git_repo(root):
            print(f"note: not a git repository, nothing staged to scan: {root}")
            return 0
        try:
            diff_text = staged_diff(root)
            prefix = git_show_prefix(root)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if not diff_text.strip():
            print("note: no staged changes to scan")
            return 0
        findings = scan_staged_diff(diff_text, prefix, excludes)
    else:
        findings = scan(root, excludes)

    if args.history:
        if not is_git_repo(root):
            print(f"error: --history needs a git repository (and git on PATH): {root}", file=sys.stderr)
            return 2
        try:
            history_findings = scan_history(root, args.history_max_commits, excludes)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        tree_keys = {(f["file"], f["rule"], f["line_sha256"]) for f in findings}
        findings.extend(f for f in history_findings if (f["file"], f["rule"], f["line_sha256"]) not in tree_keys)

    if args.write_baseline:
        try:
            write_baseline(findings, Path(args.write_baseline))
        except OSError as exc:
            print(f"error: cannot write baseline {args.write_baseline}: {exc}", file=sys.stderr)
            return 2

    if args.baseline:
        try:
            known = load_baseline(Path(args.baseline))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        findings = [f for f in findings if (f["file"], f["rule"], f["line_sha256"]) not in known]

    if args.format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2))
    elif args.json:
        print(json.dumps(findings, indent=2))
    else:
        for finding in findings:
            if "commit" in finding:
                print(f"{finding['file']}@{finding['commit']}: {finding['rule']}")
            else:
                print(f"{finding['file']}:{finding['line']}: {finding['rule']}")
        if findings:
            print(f"---\n{len(findings)} potential secret(s) found")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
