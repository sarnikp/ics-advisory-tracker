"""Load an OT asset inventory from CSV or JSON.

Column names are matched case-insensitively against a list of aliases, so
exports from most inventory tools (or a hand-maintained spreadsheet) work
without editing. Unknown columns are kept in ``Asset.extra`` and shown in
reports.
"""

from __future__ import annotations

import csv
import json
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
        z = (self.zone or "").strip().lower().replace("level", "").replace("l", "", 1).strip()
        if "dmz" in (self.zone or "").lower():
            return 3.5
        try:
            return float(z)
        except ValueError:
            return None


def _key_map(headers: list[str]) -> dict[str, str]:
    lowered = {h.strip().lower().replace(" ", "_").replace("-", "_"): h for h in headers}
    mapping: dict[str, str] = {}
    for canonical, aliases in ALIASES.items():
        for a in aliases:
            if a in lowered:
                mapping[canonical] = lowered[a]
                break
    return mapping


def _row_to_asset(row: dict, mapping: dict[str, str], index: int) -> Asset:
    def get(k: str) -> str:
        src = mapping.get(k)
        val = row.get(src) if src else None
        return "" if val is None else str(val).strip()

    used = set(mapping.values())
    extra = {k: str(v) for k, v in row.items() if k not in used and v not in (None, "")}
    asset_id = get("asset_id") or f"asset-{index:04d}"
    return Asset(
        asset_id=asset_id,
        name=get("name") or asset_id,
        vendor=get("vendor"),
        model=get("model"),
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
