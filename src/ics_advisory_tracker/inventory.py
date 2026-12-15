"""Load an OT asset inventory from CSV or JSON.

Column names are matched case-insensitively against a list of aliases, so
exports from most inventory tools (or a hand-maintained spreadsheet) work
without editing. Unknown columns are kept in ``Asset.extra`` and shown in
reports.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

ALIASES: dict[str, tuple[str, ...]] = {
    "asset_id": ("asset_id", "id", "asset", "tag", "asset_tag", "device_id"),
    "name": ("name", "hostname", "device_name", "asset_name", "display_name"),
    "vendor": ("vendor", "manufacturer", "make", "oem", "vendor_name"),
    "model": ("model", "product", "product_name", "device_model", "model_name", "type"),
    "part_number": (
        "part_number",
        "order_number",
        "mlfb",
        "catalog_number",
        "catalog",
        "article_number",
        "sku",
        "pn",
    ),
    "version": (
        "version",
        "firmware",
        "firmware_version",
        "fw",
        "fw_version",
        "software_version",
        "sw_version",
        "os_version",
        "revision",
    ),
    "ip": ("ip", "ip_address", "ipv4", "address"),
    "zone": ("zone", "purdue_level", "level", "network_zone", "segment", "area"),
    "site": ("site", "location", "plant", "facility"),
    "criticality": ("criticality", "priority", "importance", "consequence"),
    "internet_exposed": ("internet_exposed", "internet_facing", "exposed", "remote_access"),
    "owner": ("owner", "responsible", "contact"),
}

_TRUE = {"1", "true", "yes", "y", "x"}


@dataclass
class Asset:
    asset_id: str
    name: str
    vendor: str
    model: str
    part_number: str = ""
    version: str = ""
    ip: str = ""
    zone: str = ""
    site: str = ""
    criticality: str = "medium"
    internet_exposed: bool = False
    owner: str = ""
    extra: dict[str, str] = field(default_factory=dict)
    alt_models: list[str] = field(default_factory=list)

    @property
    def models(self) -> list[str]:
        """Primary model plus any other product names the inventory recorded."""
        out = [self.model] if self.model else []
        out += [m for m in self.alt_models if m and m not in out]
        return out

    @property
    def criticality_weight(self) -> float:
        """Multiplier used by the prioritiser (0.8 low .. 1.2 high)."""
        c = (self.criticality or "").strip().lower()
        table = {
            "critical": 1.25,
            "high": 1.2,
            "h": 1.2,
            "5": 1.25,
            "4": 1.2,
            "medium": 1.0,
            "med": 1.0,
            "m": 1.0,
            "3": 1.0,
            "": 1.0,
            "low": 0.8,
            "l": 0.8,
            "2": 0.9,
            "1": 0.8,
        }
        return table.get(c, 1.0)

    @property
    def purdue_level(self) -> float | None:
        z = (self.zone or "").strip().lower()
        if "dmz" in z:
            return 3.5
        # "1", "L1", "Level 2", "L1 (inferred)", "3.5"
        m = re.match(r"^(?:level|lvl|l)?\s*(\d+(?:\.\d+)?)\b", z)
        return float(m.group(1)) if m else None


def _key_map(headers: list[str]) -> dict[str, list[str]]:
    """Map each canonical field to every matching column, in alias order.

    Values are taken per row from the first non-empty column, so an export
    that fills ``model`` for some devices and only ``product_name`` for
    others still works.
    """
    lowered = {h.strip().lower().replace(" ", "_").replace("-", "_"): h for h in headers}
    mapping: dict[str, list[str]] = {}
    for canonical, aliases in ALIASES.items():
        cols = [lowered[a] for a in aliases if a in lowered]
        if cols:
            mapping[canonical] = cols
    return mapping


def _cell(val) -> str:
    if val is None:
        return ""
    if isinstance(val, (list, tuple)):
        return ";".join(str(v) for v in val if v not in (None, ""))
    return str(val).strip()


def _row_to_asset(row: dict, mapping: dict[str, list[str]], index: int) -> Asset:
    def values(k: str) -> list[str]:
        return [v for v in (_cell(row.get(c)) for c in mapping.get(k, [])) if v]

    def get(k: str) -> str:
        vals = values(k)
        return vals[0] if vals else ""

    used = {c for cols in mapping.values() for c in cols}
    extra = {k: _cell(v) for k, v in row.items() if k not in used and _cell(v)}
    asset_id = get("asset_id") or f"asset-{index:04d}"
    models = list(dict.fromkeys(values("model")))
    return Asset(
        asset_id=asset_id,
        name=get("name") or asset_id,
        vendor=get("vendor"),
        model=models[0] if models else "",
        alt_models=models[1:],
        part_number=get("part_number"),
        version=get("version"),
        ip=get("ip"),
        zone=get("zone"),
        site=get("site"),
        criticality=get("criticality") or "medium",
        internet_exposed=get("internet_exposed").lower() in _TRUE,
        owner=get("owner"),
        extra=extra,
    )


def _rows_from_json(data) -> list[dict]:
    if isinstance(data, dict):
        for key in ("assets", "devices", "inventory", "hosts", "items"):
            if isinstance(data.get(key), list):
                return data[key]
        raise ValueError("JSON inventory must be a list or contain an 'assets'/'devices' list")
    if isinstance(data, list):
        return data
    raise ValueError("Unsupported JSON inventory layout")


def load_inventory(path: str | Path) -> list[Asset]:
    p = Path(path)
    if p.suffix.lower() == ".json":
        rows = _rows_from_json(json.loads(p.read_text(encoding="utf-8")))
        headers = sorted({k for r in rows for k in r})
    else:
        with p.open(newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            rows = list(reader)
            headers = reader.fieldnames or []
    mapping = _key_map(list(headers))
    missing = [k for k in ("vendor", "model") if k not in mapping]
    if missing:
        raise ValueError(
            f"Inventory {p} has no column for {', '.join(missing)}. "
            f"Accepted names: {', '.join(ALIASES['vendor'] + ALIASES['model'])}"
        )
    assets = [_row_to_asset(r, mapping, i + 1) for i, r in enumerate(rows)]
    return [a for a in assets if a.vendor or a.model]
