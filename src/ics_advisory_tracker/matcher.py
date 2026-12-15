"""Match inventory assets against products named in CSAF advisories.

Matching is deliberately explainable. Every finding records *how* it matched
(order number, exact name, name containment or token overlap) and whether
the asset's version was confirmed inside the affected range or could not be
checked. Nothing is fuzzy-matched below a fixed threshold, and vendors must
agree before product names are compared at all.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .csaf import AFFECTED_STATUSES, FIXED_STATUSES, REVIEW_STATUSES, Advisory, Product, Vulnerability
from .inventory import Asset

_VENDOR_SUFFIXES = {
    "inc",
    "incorporated",
    "corporation",
    "corp",
    "co",
    "company",
    "ltd",
    "limited",
    "gmbh",
    "ag",
    "sa",
    "sas",
    "spa",
    "llc",
    "plc",
    "kg",
    "bv",
    "nv",
    "oy",
    "the",
    "group",
    "holdings",
    "international",
}

VENDOR_ALIASES = {
    "allen bradley": "rockwell automation",
    "allenbradley": "rockwell automation",
    "rockwell": "rockwell automation",
    "schneider": "schneider electric",
    "modicon": "schneider electric",
    "telemecanique": "schneider electric",
    "square d": "schneider electric",
    "mitsubishi": "mitsubishi electric",
    "general electric": "ge",
    "ge digital": "ge vernova",
    "hitachi": "hitachi energy",
    "hitachi abb power grids": "hitachi energy",
    "honeywell process solutions": "honeywell",
    "emerson automation solutions": "emerson",
    "aveva group": "aveva",
    "wonderware": "aveva",
    "br": "b r",
    "b r industrial automation": "b r",
    "phoenix": "phoenix contact",
    "yokogawa electric": "yokogawa",
    "johnson controls": "johnson controls",
}

_STOP = {
    "firmware",
    "series",
    "family",
    "software",
    "products",
    "product",
    "devices",
    "device",
    "the",
    "and",
    "with",
    "for",
    "all",
    "versions",
    "version",
    "module",
    "modules",
    "runtime",
}

_CATALOG_RE = re.compile(r"[a-z0-9]+(?:[-/][a-z0-9]+)+")
_PAREN_RE = re.compile(r"\(([^)]*)\)")
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokens(s: str) -> list[str]:
    return _TOKEN_RE.findall(s.lower().replace("&", " "))


def compact(s: str) -> str:
    return "".join(_tokens(s))


def normalize_vendor(name: str) -> str:
    toks = [t for t in _tokens(name) if t not in _VENDOR_SUFFIXES]
    base = " ".join(toks)
    return VENDOR_ALIASES.get(base, base)


def vendors_match(a: str, b: str) -> bool:
    na, nb = normalize_vendor(a), normalize_vendor(b)
    if not na or not nb:
        return False
    if na == nb:
        return True
    ta, tb = na.split(), nb.split()
    short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    # "siemens" ~ "siemens energy", "mitsubishi electric" ~ "mitsubishi electric iconics"
    return long_[: len(short)] == short


def _product_label(p: Product) -> str:
    """Product name without the vendor prefix and parenthesised order numbers."""
    name = _PAREN_RE.sub(" ", p.name)
    vtoks = set(_tokens(p.vendor))
    toks = [t for t in _tokens(name)]
    while toks and toks[0] in vtoks:
        toks.pop(0)
    return " ".join(toks)


@dataclass
class ProductMatch:
    method: str  # part_number | exact | contains | tokens
    strength: int  # higher is better


def match_product(asset: Asset, product: Product) -> ProductMatch | None:
    """Best match between the product and any of the asset's model names."""
    best = None
    for model in asset.models or [""]:
        m = _match_one(asset, model, product)
        if m and (best is None or m.strength > best.strength):
            best = m
    return best


def _match_one(asset: Asset, model_full: str, product: Product) -> ProductMatch | None:
    if asset.vendor and product.vendor and not vendors_match(asset.vendor, product.vendor):
        return None
    if not asset.vendor and not product.vendor:
        return None

    haystack = compact(f"{product.full_name} {product.name}")
    if asset.part_number:
        pn = compact(asset.part_number)
        if len(pn) >= 5 and pn in haystack:
            return ProductMatch("part_number", 4)

    # Catalogue-number-like tokens in the model string, e.g. "1769-L33ER/A".
    for tok in _CATALOG_RE.findall(model_full.lower()):
        for part in (tok, tok.split("/")[0]):
            c = compact(part)
            if len(c) >= 8 and any(ch.isdigit() for ch in c) and any(ch.isalpha() for ch in c) and c in haystack:
                return ProductMatch("catalog_number", 3)

    label = _product_label(product)
    if not model_full:
        return None
    cl, cm = compact(label), compact(model_full)
    # Also try the model with the vendor name stripped.
    mt = _tokens(model_full)
    vt = set(_tokens(asset.vendor))
    while mt and mt[0] in vt:
        mt.pop(0)
    cm2 = "".join(mt)
    if not cl or not cm2:
        return None
    if cl == cm2 or cl == cm:
        return ProductMatch("exact", 3)
    if len(cl) >= 4 and len(cm2) >= 4 and (cm2 in cl or cl in cm2):
        return ProductMatch("contains", 2)

    lt = {t for t in _tokens(label) if t not in _STOP}
    at = {t for t in mt if t not in _STOP}
    if lt and at:
        if lt <= at and len(lt) >= 2:
            return ProductMatch("tokens", 1)
        inter = len(lt & at)
        union = len(lt | at)
        if union and inter / union >= 0.75 and inter >= 2:
            return ProductMatch("tokens", 1)
    return None


@dataclass
class Finding:
    asset: Asset
    advisory: Advisory
    vulnerability: Vulnerability
    product: Product
    match_method: str
    version_status: str  # "affected" | "unverified" (version unknown or unparsable)
    product_status: str
    fixed_in: list[str]
    remediation: str
    cvss_score: float | None
    cvss_vector: str | None
    # Filled in by the prioritiser
    kev: dict | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    risk_score: float = 0.0
    priority: str = ""
    reasons: list[str] | None = None

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.asset.asset_id, self.advisory.id, self.vulnerability.cve)


def _fixed_versions(adv: Advisory, vuln: Vulnerability, product: Product) -> list[str]:
    out = []
    for pid, st in vuln.status.items():
        if st in ("fixed", "first_fixed", "recommended"):
            p = adv.products.get(pid)
            if p and compact(p.name) == compact(product.name):
                out.append(p.version.raw)
    return sorted(set(out))


def _remediation_text(vuln: Vulnerability, pid: str) -> str:
    fixes = [r for r in vuln.remediations if not r.product_ids or pid in r.product_ids]
    fixes.sort(key=lambda r: {"vendor_fix": 0, "workaround": 1, "mitigation": 2}.get(r.category, 3))
    if not fixes:
        return ""
    r = fixes[0]
    text = r.details.strip().replace("\n", " ")
    if len(text) > 300:
        text = text[:297] + "..."
    return f"[{r.category}] {text}"


def match_assets(assets: list[Asset], advisories: list[Advisory], *, include_unverified: bool = True) -> list[Finding]:
    """Return one finding per (asset, advisory, CVE), keeping the strongest match."""
    best: dict[tuple[str, str, str], tuple[tuple[int, int], Finding]] = {}
    for adv in advisories:
        for asset in assets:
            candidates: list[tuple[Product, ProductMatch]] = []
            for product in adv.products.values():
                m = match_product(asset, product)
                if m:
                    candidates.append((product, m))
            if not candidates:
                continue
            for vuln in adv.vulnerabilities:
                for product, m in candidates:
                    st = vuln.status.get(product.product_id)
                    if st is None or st in FIXED_STATUSES:
                        continue
                    if st not in AFFECTED_STATUSES and st not in REVIEW_STATUSES:
                        continue
                    in_range = product.version.contains(asset.version)
                    if in_range is False:
                        continue
                    vstatus = "affected" if (in_range and st in AFFECTED_STATUSES) else "unverified"
                    if vstatus == "unverified" and not include_unverified:
                        continue
                    score, vector = vuln.score_for(product.product_id)
                    f = Finding(
                        asset=asset,
                        advisory=adv,
                        vulnerability=vuln,
                        product=product,
                        match_method=m.method,
                        version_status=vstatus,
                        product_status=st,
                        fixed_in=_fixed_versions(adv, vuln, product),
                        remediation=_remediation_text(vuln, product.product_id),
                        cvss_score=score,
                        cvss_vector=vector,
                    )
                    rank = (1 if vstatus == "affected" else 0, m.strength)
                    prev = best.get(f.key)
                    if prev is None or rank > prev[0]:
                        best[f.key] = (rank, f)
    return [f for _, f in best.values()]
