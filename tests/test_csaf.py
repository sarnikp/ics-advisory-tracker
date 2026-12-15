from ics_advisory_tracker.csaf import load_advisories, load_advisory


def test_parse_product_tree(samples):
    adv = load_advisory(samples / "advisories" / "icsa-24-326-06.json")
    assert adv.id == "ICSA-24-326-06"
    assert adv.url.endswith("/icsa-24-326-06")
    names = {(p.vendor, p.name, p.version.raw) for p in adv.products.values()}
    assert ("Schneider Electric", "PowerLogic PM5320", "<=2.3.8") in names
    v = adv.vulnerabilities[0]
    assert v.cve == "CVE-2024-9409"
    assert v.cvss_score == 7.5
    assert v.status["CSAFPID-0004"] == "fixed"
    assert v.status["CSAFPID-0001"] == "known_affected"


def test_load_directory_skips_bad_files(tmp_path, samples):
    (tmp_path / "broken.json").write_text("{not json")
    advisories, errors = load_advisories([samples / "advisories", tmp_path / "broken.json"])
    assert len(advisories) >= 10
    assert len(errors) == 1


def test_sectors_note(samples):
    adv = load_advisory(samples / "advisories" / "icsa-24-030-01.json")
    assert adv.sectors
