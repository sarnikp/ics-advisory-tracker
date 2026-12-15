"""Download and load the public feeds the tracker uses.

* CISA ICS advisories (CSAF) from https://github.com/cisagov/CSAF
* CISA Known Exploited Vulnerabilities (KEV) catalogue
* FIRST EPSS scores

Every loader also accepts a local file so the tool works fully offline
(air-gapped OT networks are the normal case, not the exception).
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import os
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

USER_AGENT = "ics-advisory-tracker (+https://github.com/sarnikp/ics-advisory-tracker)"

CSAF_BASE = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/"
KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)
EPSS_API = "https://api.first.org/data/v1/epss"


def http_get(url: str, timeout: float = 60.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


# --------------------------------------------------------------------------- CSAF


def parse_changes_csv(text: str) -> dict[str, str]:
    """Parse the provider's changes.csv: ``"2026/icsa-26-344-01.json","2026-12-10T..."``."""
    out: dict[str, str] = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 2 and row[0].endswith(".json"):
            out[row[0]] = row[1]
    return out


def select_changes(
    changes: dict[str, str],
    *,
    since: str | None = None,
    include_medical: bool = False,
    state: dict[str, str] | None = None,
) -> list[str]:
    """Pick which advisory paths need downloading."""
    state = state or {}
    picked = []
    for path, updated in changes.items():
        name = path.rsplit("/", 1)[-1]
        if name.startswith("icsma-") and not include_medical:
            continue
        if since and updated[:10] < since:
            continue
        if state.get(path) == updated:
            continue
        picked.append(path)
    return sorted(picked)


def sync_csaf(
    dest: str | Path,
    *,
    since: str | None = None,
    include_medical: bool = False,
    limit: int | None = None,
    workers: int = 8,
    base_url: str = CSAF_BASE,
    log=print,
) -> tuple[int, int]:
    """Incrementally mirror CISA's OT CSAF advisories into ``dest``.

    Returns ``(downloaded, failed)``. A ``.sync-state.json`` file remembers the
    release date of every advisory so later runs only fetch what changed.
    """
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    state_file = dest / ".sync-state.json"
    state = json.loads(state_file.read_text()) if state_file.exists() else {}
    changes = parse_changes_csv(http_get(base_url + "changes.csv").decode("utf-8"))
    if limit:
        # Restrict to the N most recently updated advisories before checking state,
        # so repeated runs with the same --limit stay incremental.
        newest = sorted(
            select_changes(changes, since=since, include_medical=include_medical),
            key=lambda p: changes[p],
            reverse=True,
        )[:limit]
        changes_view = {p: changes[p] for p in newest}
    else:
        changes_view = changes
    todo = select_changes(changes_view, since=since, include_medical=include_medical, state=state)
    log(f"{len(changes)} advisories listed, {len(todo)} new or updated to download")

    def fetch(path: str) -> tuple[str, bool]:
        target = dest / path
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            data = http_get(base_url + urllib.parse.quote(path))
            json.loads(data)  # validate before writing
            tmp = target.with_suffix(".json.part")
            tmp.write_bytes(data)
            os.replace(tmp, target)
            return path, True
        except Exception as exc:  # noqa: BLE001 - report and continue
            print(f"  failed {path}: {exc}", file=sys.stderr)
            return path, False

    ok = failed = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for path, success in pool.map(fetch, todo):
            if success:
                state[path] = changes[path]
                ok += 1
            else:
                failed += 1
    state_file.write_text(json.dumps(state, indent=0, sort_keys=True))
    return ok, failed


# --------------------------------------------------------------------------- KEV


def load_kev(path: str | Path) -> dict[str, dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}


def download_kev(dest: str | Path) -> Path:
    dest = Path(dest)
    last: Exception | None = None
    for url in KEV_URLS:
        try:
            data = http_get(url)
            json.loads(data)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            return dest
        except Exception as exc:  # noqa: BLE001
            last = exc
    raise RuntimeError(f"Could not download KEV catalogue: {last}")


# --------------------------------------------------------------------------- EPSS


def load_epss(path: str | Path) -> dict[str, tuple[float, float]]:
    """Load EPSS scores from the FIRST bulk CSV (optionally gzipped) or a JSON
    file previously written by :func:`download_epss`.

    Returns ``{cve: (epss, percentile)}``.
    """
    p = Path(path)
    raw = p.read_bytes()
    if p.suffix == ".gz":
        raw = gzip.decompress(raw)
    text = raw.decode("utf-8")
    if p.suffix == ".json" or text.lstrip().startswith("{"):
        data = json.loads(text)
        rows = data.get("data", data) if isinstance(data, dict) else data
        if isinstance(rows, dict):
            return {k: (float(v[0]), float(v[1])) for k, v in rows.items()}
        return {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in rows}
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    out = {}
    for row in csv.DictReader(lines):
        try:
            out[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
        except (KeyError, ValueError):
            continue
    return out


def download_epss(cves: list[str], dest: str | Path, batch: int = 100) -> Path:
    """Fetch EPSS scores for specific CVEs from the FIRST API and save as JSON."""
    out: dict[str, list[float]] = {}
    cves = sorted(set(cves))
    for i in range(0, len(cves), batch):
        chunk = cves[i : i + batch]
        url = f"{EPSS_API}?cve={','.join(chunk)}"
        data = json.loads(http_get(url))
        for r in data.get("data", []):
            out[r["cve"]] = [float(r["epss"]), float(r["percentile"])]
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps({"source": EPSS_API, "data": out}, indent=1, sort_keys=True))
    return dest
