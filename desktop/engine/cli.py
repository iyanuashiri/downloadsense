"""CLI: watch Downloads, scan one file, or scan whole folder (read-only)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .enrich import enrich
from .explain import explain
from .watcher import watch

DEFAULT_LOG = Path(__file__).resolve().parents[2] / "data" / "events.jsonl"
DEFAULT_DOWNLOADS = str(Path.home() / "Downloads")  # machine-agnostic


def cmd_scan_file(args):
    ev = enrich(Path(args.file))
    ev["ai_explanation"] = explain(ev)
    print(json.dumps(ev, indent=2))
    print("\n" + ev["ai_explanation"])
    if args.log:
        DEFAULT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(DEFAULT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev) + "\n")


def cmd_scan_folder(args):
    folder = Path(args.folder)
    files = sorted([p for p in folder.iterdir() if p.is_file()])[: args.limit]
    print(f"Scanning {len(files)} files in {folder} (read-only, no execution)")
    for p in files:
        try:
            ev = enrich(p)
            ev["ai_explanation"] = explain(ev)
            if ev["risk"] in ("medium", "high") or args.verbose:
                print("\n" + ev["ai_explanation"])
            if args.log:
                DEFAULT_LOG.parent.mkdir(parents=True, exist_ok=True)
                with open(DEFAULT_LOG, "a", encoding="utf-8") as f:
                    f.write(json.dumps(ev) + "\n")
        except Exception as e:
            print(f"[error] {p.name}: {e}")


def main():
    ap = argparse.ArgumentParser(prog="downloadsense")
    sub = ap.add_subparsers(required=True)

    w = sub.add_parser("watch", help="watch Downloads live")
    w.add_argument("--folder", default=DEFAULT_DOWNLOADS)
    w.add_argument("--log", default=str(DEFAULT_LOG))
    w.set_defaults(func=lambda a: watch(Path(a.folder), Path(a.log)))

    s = sub.add_parser("scan-file", help="enrich + explain one file")
    s.add_argument("file")
    s.add_argument("--log", action="store_true")
    s.set_defaults(func=cmd_scan_file)

    sf = sub.add_parser("scan-folder", help="read-only scan of a folder")
    sf.add_argument("--folder", default=DEFAULT_DOWNLOADS)
    sf.add_argument("--limit", type=int, default=200)
    sf.add_argument("--verbose", action="store_true")
    sf.add_argument("--log", action="store_true")
    sf.set_defaults(func=cmd_scan_folder)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
