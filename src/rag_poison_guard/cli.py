"""Command-line interface for rag-poison-guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .sanitizer import CorpusSanitizer
from .scanner import DocumentScanner

_SCAN_EXTS = {".md", ".html", ".htm", ".txt", ".json"}


def _collect_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(
            p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in _SCAN_EXTS
        )
    return []


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    files = _collect_files(target)
    if not files:
        print(f"Error: no scannable files found at {target}", file=sys.stderr)
        return 2

    scanner = DocumentScanner()
    reports = [scanner.scan_file(f) for f in files]
    any_poisoned = any(not r.clean for r in reports)

    if args.json:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        for r in reports:
            status = "CLEAN" if r.clean else f"POISONED (risk={r.risk_score}/100)"
            print(f"[{status}] {r.source} (sha256={r.sha256[:12]}...)")
            for f in r.findings:
                print(
                    f"  - [{f.severity.value.upper()}] {f.vector_type.value} "
                    f"(+{f.risk_weight}) -> {f.reason}"
                )

    return 1 if any_poisoned else 0


def _cmd_sanitize(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    if not in_path.is_file():
        print(f"Error: input file not found: {in_path}", file=sys.stderr)
        return 2

    sanitizer = CorpusSanitizer(quarantine_threshold=args.threshold)
    res = sanitizer.sanitize_file(in_path, out_path=args.out)

    if args.quarantine_report:
        Path(args.quarantine_report).write_text(
            json.dumps(res.provenance_report(), indent=2), encoding="utf-8"
        )

    print(f"Sanitized : {in_path} -> {args.out}")
    print(f"  Original SHA-256  : {res.original_sha256[:16]}...")
    print(f"  Sanitized SHA-256 : {res.sanitized_sha256[:16]}...")
    print(f"  Clean chunks      : {len(res.clean_chunks)}")
    print(f"  Quarantined       : {len(res.quarantined)}")
    print(f"  Stripped vectors  : {res.stripped_count}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rag-poison-guard",
        description="Knowledge-base & RAG ingestion sanitizer catching indirect prompt injections.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a file or directory for RAG poisoning")
    p_scan.add_argument("path", help="File or directory path to scan")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")
    p_scan.set_defaults(func=_cmd_scan)

    p_san = sub.add_parser("sanitize", help="Strip hidden vectors and quarantine poisoned chunks")
    p_san.add_argument("input", help="Input document path")
    p_san.add_argument("--out", required=True, help="Output path for clean sanitized document")
    p_san.add_argument(
        "--quarantine-report",
        help="Optional JSON path to write SHA-256 quarantine provenance report",
    )
    p_san.add_argument(
        "--threshold",
        type=int,
        default=45,
        help="Residual chunk risk threshold for quarantine (default: 45)",
    )
    p_san.set_defaults(func=_cmd_sanitize)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
