import pytest

from ics_advisory_tracker.csaf import Product, load_advisories
from ics_advisory_tracker.inventory import Asset, load_inventory
from ics_advisory_tracker.matcher import match_assets, match_product, normalize_vendor, vendors_match
from ics_advisory_tracker.versions import VersionRange


def _asset(**kw):
    base = dict(asset_id="A1", name="a", vendor="Siemens", model="", version="")
    base.update(kw)
    return Asset(**base)


def _product(vendor, name, rng="*", full=""):
    return Product("P1", vendor, name, VersionRange.parse(rng), full or f"{vendor} {name}: {rng}")


@pytest.mark.parametrize(
    "a,b,ok",
    [
        ("Allen-Bradley", "Rockwell Automation", True),
        ("Schneider Electric SE", "Schneider Electric", True),
        ("Mitsubishi Electric Corporation", "Mitsubishi Electric", True),
        ("Siemens AG", "Siemens", True),
        ("Siemens", "Schneider Electric", False),
        ("Johnson Controls, Inc.", "Johnson Controls Inc.", True),
    ],
)
def test_vendor_matching(a, b, ok):
    assert vendors_match(a, b) is ok


def test_normalize_vendor_strips_suffixes():
    assert normalize_vendor("Hitachi Energy Ltd.") == "hitachi energy"


def test_part_number_match():
    p = _product("Siemens", "SIMATIC S7-1200 CPU 1214C DC/DC/DC (6ES7214-1AG40-0XB0)")
    m = match_product(_asset(model="S7-1200", part_number="6ES7 214-1AG40-0XB0"), p)
    assert m and m.method == "part_number"


def test_exact_and_contains():
    p = _product("Emerson", "GC700XA")
    assert match_product(_asset(vendor="Emerson", model="GC700XA"), p).method == "exact"
    assert match_product(_asset(vendor="Emerson", model="Rosemount GC700XA"), p).method == "contains"


def test_vendor_mismatch_blocks_match():
    p = _product("Siemens", "RouterOS")
    assert match_product(_asset(vendor="MikroTik", model="RouterOS"), p) is None


def test_short_names_do_not_overmatch():
    p = _product("Unitronics", "OS", "<12.38")
    assert match_product(_asset(vendor="Unitronics", model="Vision 570"), p) is None


def test_end_to_end_sample(samples):
    assets = load_inventory(samples / "inventory.csv")
    advisories, _ = load_advisories([samples / "advisories"])
    findings = match_assets(assets, advisories)
    hit = {(f.asset.asset_id, f.vulnerability.cve) for f in findings}
    # Vulnerable versions are flagged
    assert ("PLC-101", "CVE-2024-47100") in hit
    assert ("MTR-01", "CVE-2024-9409") in hit
    assert ("RTU-01", "CVE-2024-1531") in hit
    # Patched versions are not
    assert not any(a == "PLC-102" for a, _ in hit)
    assert not any(a == "MTR-02" for a, _ in hit)
    # Unrelated assets are not matched
    assert not any(a == "HIST-01" for a, _ in hit)
    # One finding per asset/advisory/CVE even when many product rows match
    assert len(hit) == len(findings)


def test_fixed_in_is_reported(samples):
    assets = [a for a in load_inventory(samples / "inventory.csv") if a.asset_id == "MTR-01"]
    advisories, _ = load_advisories([samples / "advisories" / "icsa-24-326-06.json"])
    (f,) = match_assets(assets, advisories)
    assert f.fixed_in == ["2.4.0"]
    assert f.remediation.startswith("[vendor_fix]")


def test_unknown_version_is_unverified():
    adv_assets = [_asset(vendor="Emerson", model="GC700XA", version="")]
    from pathlib import Path

    from ics_advisory_tracker.csaf import load_advisory

    adv = load_advisory(Path(__file__).parent.parent / "samples/advisories/icsa-24-030-01.json")
    findings = match_assets(adv_assets, [adv])
    assert findings and all(f.version_status == "unverified" for f in findings)
    assert match_assets(adv_assets, [adv], include_unverified=False) == []


def test_matches_ot_asset_inventory_export(samples):
    assets = {a.asset_id: a for a in load_inventory(samples / "ot-asset-inventory-export.csv")}
    s7 = _product("Siemens", "SIMATIC S7-300 CPU 315-2 PN/DP (6ES7315-2EH14-0AB0)", "<V3.2.19")
    assert match_product(assets["10.10.30.10"], s7).method == "part_number"
    m340 = _product("Schneider Electric", "Modicon M340", "*")
    assert match_product(assets["10.10.30.20"], m340).method == "exact"
    logix = Product("P1", "Rockwell Automation", "CompactLogix 5370 1769-L33ER", VersionRange.parse("<=32.011"), "")
    assert vendors_match(assets["10.10.30.30"].vendor, "Rockwell Automation")
    assert match_product(assets["10.10.30.30"], logix) is not None
