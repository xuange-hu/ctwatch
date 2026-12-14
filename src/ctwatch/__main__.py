"""CLI for ctwatch."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import analyze, load_certs, render_text


DEMO_ENTRIES = [
    {"domain": "examp1e.com", "issuer": "Let's Encrypt", "not_before": "2026-12-09T00:00:00Z"},
    {"domain": "*.example.com", "issuer": "DigiCert", "not_before": "2026-12-09T01:00:00Z"},
    {"domain": "example.com", "issuer": "DigiCert", "not_before": "2026-12-09T02:00:00Z"},
    {"domain": "rnicrosoft.com", "issuer": "Unknown CA", "not_before": "2026-12-09T03:00:00Z",
     "sans": ["www.rnicrosoft.com"]},
]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ctwatch", description="Certificate Transparency anomaly watch")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("watch")
    s.add_argument("entries")
    s.add_argument("--protected", required=True, help="comma-separated protected domains")
    s.add_argument("--issuers", help="comma-separated allowed issuers")
    s.add_argument("--format", choices=("text", "json"), default="text")
    s.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default="none")
    d = sub.add_parser("demo")
    d.add_argument("--dir", required=True)
    d.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.cmd == "demo":
        os.makedirs(args.dir, exist_ok=True)
        target = os.path.join(args.dir, "entries.json")
        with open(target, "w", encoding="utf-8") as fh:
            json.dump(DEMO_ENTRIES, fh, indent=2)
        args.entries = target
        args.protected = "example.com,microsoft.com"
        args.issuers = "DigiCert,Let's Encrypt"

    try:
        with open(args.entries, encoding="utf-8") as fh:
            certs = load_certs(fh.read())
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    protected = [x.strip() for x in args.protected.split(",") if x.strip()]
    issuers = [x.strip() for x in args.issuers.split(",") if x.strip()] if getattr(args, "issuers", None) else None
    rep = analyze(certs, protected, issuers)

    if args.format == "json":
        print(json.dumps(rep.as_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_text(rep))
    if getattr(args, "fail_on", "none") != "none":
        rank = ("critical", "high", "medium", "low")
        threshold = rank.index(args.fail_on)
        if any(rank.index(f.severity) <= threshold for f in rep.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
