"""Command line interface.

ics-advisory-tracker sync      mirror CISA CSAF advisories (+ KEV) locally
ics-advisory-tracker scan      match an inventory against advisories and write a report
ics-advisory-tracker advisory  show what one advisory affects
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .csaf import load_advisories, load_advisory
from .feeds import download_epss, download_kev, load_epss, load_kev, sync_csaf
from .inventory import load_inventory
from .matcher import match_assets
from .prioritize import prioritize
from .report import summary, to_csv, to_html, to_json, to_markdown

FORMATS = {"md": "markdown", "markdown": "markdown", "html": "html", "csv": "csv", "json": "json"}
PRIORITY_ORDER = ["P1", "P2", "P3", "P4"]


def _cmd_sync(args: argparse.Namespace) -> int:
    data = Path(args.data_dir)
    ok, failed = sync_csaf(
        data / "csaf",
        since=args.since,
        include_medical=args.include_medical,
        limit=args.limit,
    )
    print(f"CSAF: downloaded {ok}, failed {failed} -> {data / 'csaf'}")
    if not args.skip_kev:
        p = download_kev(data / "kev.json")
        print(f"KEV:  {len(load_kev(p))} entries -> {p}")
    return 1 if failed and not ok else 0


def _render(fmt: str, findings, meta) -> str:
    return {
        "markdown": lambda: to_markdown(findings, meta),
        "html": lambda: to_html(findings, meta),
        "csv": lambda: to_csv(findings),
        "json": lambda: to_json(findings, meta),
    }[fmt]()


def _cmd_scan(args: argparse.Namespace) -> int:
    assets = load_inventory(args.inventory)
    advisories, errors = load_advisories(args.advisories)
    for path, err in errors:
        print(f"warning: skipped {path}: {err}", file=sys.stderr)
    if not advisories:
        print("error: no advisories loaded; run `sync` or pass --advisories", file=sys.stderr)
        return 2

    kev = load_kev(args.kev) if args.kev and Path(args.kev).exists() else {}
    findings = match_assets(assets, advisories, include_unverified=not args.confirmed_only)

    epss = {}
    if args.epss and Path(args.epss).exists():
        epss = load_epss(args.epss)
    elif args.fetch_epss and findings:
        dest = Path(args.data_dir) / "epss.json"
        try:
            epss = load_epss(download_epss([f.vulnerability.cve for f in findings], dest))
        except Exception as exc:  # noqa: BLE001
            print(f"warning: EPSS download failed ({exc}); continuing without EPSS", file=sys.stderr)

    findings = prioritize(findings, kev, epss)
    if args.min_priority:
        keep = PRIORITY_ORDER[: PRIORITY_ORDER.index(args.min_priority) + 1]
        findings = [f for f in findings if f.priority in keep]

    meta = summary(findings, len(assets), len(advisories))
    outputs = args.output or ["-"]
    for out in outputs:
        fmt = args.format
        if out != "-" and not fmt:
            fmt = FORMATS.get(Path(out).suffix.lstrip(".").lower(), "markdown")
        fmt = FORMATS.get(fmt or "markdown", "markdown")
        text = _render(fmt, findings, meta)
        if out == "-":
            sys.stdout.write(text)
        else:
            Path(out).parent.mkdir(parents=True, exist_ok=True)
            Path(out).write_text(text, encoding="utf-8")
            print(f"wrote {out} ({fmt})", file=sys.stderr)

    print(
        f"{meta['findings']} findings on {meta['affected_assets']}/{meta['assets_scanned']} assets "
        f"from {meta['advisories_scanned']} advisories | "
        + " ".join(f"{p}:{n}" for p, n in meta["by_priority"].items()),
        file=sys.stderr,
    )
    if args.fail_on:
        bad = PRIORITY_ORDER[: PRIORITY_ORDER.index(args.fail_on) + 1]
        if any(f.priority in bad for f in findings):
            return 3
    return 0


def _cmd_advisory(args: argparse.Namespace) -> int:
    adv = load_advisory(args.file)
    print(f"{adv.id}  {adv.title}")
    print(f"released {adv.initial_release[:10]}, updated {adv.current_release[:10]}  {adv.url}")
    if adv.sectors:
        print("sectors: " + ", ".join(adv.sectors))
    print("\nProducts:")
    for p in adv.products.values():
        flag = "" if p.version.parseable else "  [range not machine-readable]"
        print(f"  {p.product_id}  {p.vendor} | {p.name} | {p.version.raw}{flag}")
    print("\nVulnerabilities:")
    for v in adv.vulnerabilities:
        affected = sorted(pid for pid, st in v.status.items() if "affected" in st)
        print(f"  {v.cve}  CVSS {v.cvss_score}  {v.cwe or ''}  affects {', '.join(affected)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ics-advisory-tracker",
        description="Match CISA ICS advisories (CSAF) to an OT asset inventory; prioritise with CVSS, KEV, EPSS.",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--data-dir", default=".iat-data", help="where synced feeds live (default .iat-data)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sync", help="download/refresh CISA CSAF advisories and the KEV catalogue")
    s.add_argument("--since", help="only advisories released or updated on/after YYYY-MM-DD")
    s.add_argument("--limit", type=int, help="only the N most recently updated advisories")
    s.add_argument("--include-medical", action="store_true", help="also fetch ICSMA (medical) advisories")
    s.add_argument("--skip-kev", action="store_true")
    s.set_defaults(func=_cmd_sync)

    sc = sub.add_parser("scan", help="match inventory against advisories and write a report")
    sc.add_argument("inventory", help="asset inventory (.csv or .json)")
    sc.add_argument("--advisories", nargs="+", help="CSAF files or directories (default: <data-dir>/csaf)")
    sc.add_argument("--kev", help="KEV JSON (default: <data-dir>/kev.json if present)")
    sc.add_argument("--epss", help="EPSS CSV/CSV.gz/JSON file")
    sc.add_argument("--fetch-epss", action="store_true", help="fetch EPSS for matched CVEs from api.first.org")
    sc.add_argument(
        "-o", "--output", action="append", help="output file (repeatable); format from extension; '-' for stdout"
    )
    sc.add_argument("-f", "--format", choices=sorted(FORMATS), help="force output format")
    sc.add_argument("--min-priority", choices=PRIORITY_ORDER, help="only report this priority and higher")
    sc.add_argument("--confirmed-only", action="store_true", help="drop matches whose version could not be confirmed")
    sc.add_argument(
        "--fail-on", choices=PRIORITY_ORDER, help="exit 3 if any finding at this priority or higher (for CI)"
    )
    sc.set_defaults(func=_cmd_scan)

    a = sub.add_parser("advisory", help="print the products and CVEs in one CSAF advisory")
    a.add_argument("file")
    a.set_defaults(func=_cmd_advisory)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "scan":
        if not args.advisories:
            args.advisories = [str(Path(args.data_dir) / "csaf")]
        if not args.kev:
            args.kev = str(Path(args.data_dir) / "kev.json")
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
