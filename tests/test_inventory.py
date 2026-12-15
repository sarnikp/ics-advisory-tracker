import json

import pytest

from ics_advisory_tracker.inventory import load_inventory


def test_csv_aliases(tmp_path):
    p = tmp_path / "inv.csv"
    p.write_text("Tag,Manufacturer,Product,FW Version,Purdue Level,Criticality\nX1,Siemens,S7-1500,2.9,L1,High\n")
    (a,) = load_inventory(p)
    assert (a.asset_id, a.vendor, a.model, a.version) == ("X1", "Siemens", "S7-1500", "2.9")
    assert a.purdue_level == 1.0
    assert a.criticality_weight == 1.2


def test_json_wrapped_list(tmp_path):
    p = tmp_path / "inv.json"
    p.write_text(
        json.dumps({"assets": [{"id": "a", "vendor": "ABB", "model": "RMC-100", "firmware": "1.0", "zone": "DMZ"}]})
    )
    (a,) = load_inventory(p)
    assert a.purdue_level == 3.5
    assert a.version == "1.0"


def test_missing_required_columns(tmp_path):
    p = tmp_path / "inv.csv"
    p.write_text("hostname,ip\nfoo,1.2.3.4\n")
    with pytest.raises(ValueError, match="vendor"):
        load_inventory(p)


def test_sample_inventory(samples):
    assets = load_inventory(samples / "inventory.csv")
    assert len(assets) == 16
    assert any(a.internet_exposed for a in assets)


def test_ot_asset_inventory_export(samples):
    """The CSV written by github.com/sarnikp/ot-asset-inventory loads as-is."""
    assets = {a.asset_id: a for a in load_inventory(samples / "ot-asset-inventory-export.csv")}
    # Rows without any vendor/model identity are skipped
    assert "10.10.20.10" not in assets
    plc = assets["10.10.30.10"]
    assert (plc.vendor, plc.part_number, plc.version) == ("Siemens", "6ES7 315-2EH14-0AB0", "V3.2.6")
    assert plc.purdue_level == 1.0
    assert plc.name == "PLC_INTAKE"
    m340 = assets["10.10.30.20"]
    assert m340.models == ["BMX P34 2020", "Modicon M340"]
    assert m340.extra["role"] == "PLC / controller"


def test_json_list_values_are_joined(tmp_path):
    p = tmp_path / "inv.json"
    p.write_text(json.dumps({"assets": [{"vendor": "Siemens", "model": "X", "protocols_used": ["s7comm", "modbus"]}]}))
    (a,) = load_inventory(p)
    assert a.extra["protocols_used"] == "s7comm;modbus"
