"""Parse CISA ICS advisories published in CSAF 2.0 JSON.

Only the parts the tracker needs are extracted: the product tree (vendor,
product name, version range per product id), and for each vulnerability the
CVE, CVSS, product status and remediations.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .versions import VersionRange

# Product status buckets from CSAF 2.0 section 3.2.3.9
AFFECTED_STATUSES = ("known_affected", "first_affected", "last_affected")
REVIEW_STATUSES = ("under_investigation",)
FIXED_STATUSES = ("fixed", "first_fixed", "known_not_affected", "recommended")


@dataclass
class Product:
    product_id: str
    vendor: str
    name: str
    version: VersionRange
    full_name: str
    family: str = ""


@dataclass
class Remediation:
    category: str
    details: str
    url: str | None
    product_ids: tuple[str, ...]


@dataclass
class Vulnerability:
    cve: str
    title: str
    cwe: str | None
    cvss_score: float | None
    cvss_vector: str | None
    cvss_severity: str | None
    product_scores: dict[str, tuple[float, str | None]]
    status: dict[str, str]  # product_id -> status bucket
    remediations: list[Remediation]
    description: str = ""

    def score_for(self, product_id: str) -> tuple[float | None, str | None]:
        if product_id in self.product_scores:
            return self.product_scores[product_id]
        return self.cvss_score, self.cvss_vector


@dataclass
class Advisory:
    id: str
    title: str
    initial_release: str
    current_release: str
    revision: str
    products: dict[str, Product]
    vulnerabilities: list[Vulnerability]
    sectors: list[str] = field(default_factory=list)
    source: str = ""

    @property
    def url(self) -> str:
        return f"https://www.cisa.gov/news-events/ics-advisories/{self.id.lower()}"

    @property
    def max_cvss(self) -> float | None:
        scores = [v.cvss_score for v in self.vulnerabilities if v.cvss_score is not None]
        return max(scores) if scores else None


def _walk(branches: list, vendor: str, family: str, name: str, out: dict[str, Product]) -> None:
    for br in branches or []:
        cat = br.get("category", "")
        bname = str(br.get("name", "")).strip()
        v, f, n = vendor, family, name
        if cat == "vendor":
            v = bname
        elif cat == "product_family":
            f = bname
        elif cat == "product_name":
            n = bname
        prod = br.get("product")
        if prod:
            pid = prod.get("product_id")
            full = prod.get("name", "")
            if cat == "product_version_range":
                vr = VersionRange.parse(bname)
            elif cat == "product_version":
                vr = VersionRange.parse(bname, exact=True)
            else:
                # Product leaf without a version branch: every version.
                vr = VersionRange.parse("*")
            out[pid] = Product(
                product_id=pid,
                vendor=v,
                name=n or f or full,
                version=vr,
                full_name=full,
                family=f,
            )
        if br.get("branches"):
            _walk(br["branches"], v, f, n, out)


def _parse_products(tree: dict) -> dict[str, Product]:
    products: dict[str, Product] = {}
    _walk(tree.get("branches", []), "", "", "", products)
    for fpn in tree.get("full_product_names", []) or []:
        pid = fpn.get("product_id")
        if pid and pid not in products:
            products[pid] = Product(pid, "", fpn.get("name", ""), VersionRange.parse("*"), fpn.get("name", ""))
    return products


def _parse_vuln(v: dict) -> Vulnerability:
    cve = v.get("cve") or (v.get("ids") or [{}])[0].get("text", "UNKNOWN")
    cwe = None
    if isinstance(v.get("cwe"), dict):
        cwe = v["cwe"].get("id")
    product_scores: dict[str, tuple[float, str | None]] = {}
    best: tuple[float, str | None, str | None] | None = None
    for s in v.get("scores", []) or []:
        cv = s.get("cvss_v3") or s.get("cvss_v4") or s.get("cvss_v2")
        if not cv:
            continue
        score = cv.get("baseScore")
        if score is None:
            continue
        vec = cv.get("vectorString")
        sev = cv.get("baseSeverity")
        for pid in s.get("products", []) or []:
            if pid not in product_scores or product_scores[pid][0] < score:
                product_scores[pid] = (float(score), vec)
        if best is None or score > best[0]:
            best = (float(score), vec, sev)
    status: dict[str, str] = {}
    for bucket, pids in (v.get("product_status") or {}).items():
        for pid in pids:
            status[pid] = bucket
    rems = [
        Remediation(
            category=r.get("category", ""),
            details=r.get("details", ""),
            url=r.get("url"),
            product_ids=tuple(r.get("product_ids", []) or []),
        )
        for r in v.get("remediations", []) or []
    ]
    desc = ""
    for n in v.get("notes", []) or []:
        if n.get("category") == "description":
            desc = n.get("text", "")
            break
    return Vulnerability(
        cve=cve,
        title=v.get("title", ""),
        cwe=cwe,
        cvss_score=best[0] if best else None,
        cvss_vector=best[1] if best else None,
        cvss_severity=best[2] if best else None,
        product_scores=product_scores,
        status=status,
        remediations=rems,
        description=desc,
    )


def parse_advisory(data: dict, source: str = "") -> Advisory:
    doc = data.get("document", {})
    tracking = doc.get("tracking", {})
    sectors: list[str] = []
    for n in doc.get("notes", []) or []:
        if n.get("title", "").lower() == "critical infrastructure sectors":
            sectors = [s.strip() for s in n.get("text", "").split(",") if s.strip()]
    return Advisory(
        id=tracking.get("id", Path(source).stem.upper() if source else "UNKNOWN"),
        title=doc.get("title", ""),
        initial_release=tracking.get("initial_release_date", ""),
        current_release=tracking.get("current_release_date", ""),
        revision=str(tracking.get("version", "")),
        products=_parse_products(data.get("product_tree", {}) or {}),
        vulnerabilities=[_parse_vuln(v) for v in data.get("vulnerabilities", []) or []],
        sectors=sectors,
        source=source,
    )


def load_advisory(path: str | Path) -> Advisory:
    p = Path(path)
    with p.open(encoding="utf-8") as fh:
        return parse_advisory(json.load(fh), source=str(p))


def iter_advisory_files(paths: Iterable[str | Path]) -> Iterator[Path]:
    for p in paths:
        p = Path(p)
        if p.is_dir():
            yield from sorted(p.rglob("*.json"))
        elif p.suffix == ".json":
            yield p


def load_advisories(paths: Iterable[str | Path]) -> tuple[list[Advisory], list[tuple[Path, str]]]:
    """Load every CSAF JSON under the given files/directories.

    Returns ``(advisories, errors)`` so one malformed file does not stop a run.
    """
    advisories, errors = [], []
    for f in iter_advisory_files(paths):
        try:
            adv = load_advisory(f)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            errors.append((f, str(exc)))
            continue
        if adv.vulnerabilities:
            advisories.append(adv)
    return advisories, errors
