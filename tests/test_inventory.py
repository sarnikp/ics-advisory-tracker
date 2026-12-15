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
