import json

from ics_advisory_tracker.cli import main
from ics_advisory_tracker.feeds import load_epss, load_kev, parse_changes_csv, select_changes


def _scan(samples, tmp_path, *extra):
    out = tmp_path / "report.json"
    rc = main(
        [
            "scan",
            str(samples / "inventory.csv"),
            "--advisories",
            str(samples / "advisories"),
            "--kev",
            str(samples / "kev-sample.json"),
            "--epss",
            str(samples / "epss-sample.csv"),
            "-o",
            str(out),
            *extra,
        ]
    )
    return rc, json.loads(out.read_text())


def test_kev_hits_are_p1(samples, tmp_path):
    rc, data = _scan(samples, tmp_path)
    assert rc == 0
    kev_rows = [r for r in data["findings"] if r["kev"]]
    assert {r["cve"] for r in kev_rows} == {"CVE-2023-6448", "CVE-2026-110936"}
    assert all(r["priority"] == "P1" for r in kev_rows)
    # sorted: P1 first, by score
    pris = [r["priority"] for r in data["findings"]]
    assert pris == sorted(pris)


def test_internet_exposure_raises_score(samples, tmp_path):
    _, data = _scan(samples, tmp_path)
    row = next(r for r in data["findings"] if r["asset_id"] == "RTR-001")
    assert "internet exposed" in row["reasons"]


def test_fail_on_and_min_priority(samples, tmp_path):
    rc, data = _scan(samples, tmp_path, "--fail-on", "P1", "--min-priority", "P2")
    assert rc == 3
    assert {r["priority"] for r in data["findings"]} <= {"P1", "P2"}


def test_all_formats(samples, tmp_path):
    for ext in ("md", "html", "csv"):
        out = tmp_path / f"r.{ext}"
        assert (
            main(["scan", str(samples / "inventory.csv"), "--advisories", str(samples / "advisories"), "-o", str(out)])
            == 0
        )
        text = out.read_text()
        assert "ICSA-25-021-02" in text
    assert "<table>" in (tmp_path / "r.html").read_text()


def test_feed_loaders(samples):
    assert "CVE-2023-6448" in load_kev(samples / "kev-sample.json")
    e = load_epss(samples / "epss-sample.csv")
    assert e["CVE-2023-6448"][1] > 0.9


def test_select_changes_is_incremental():
    changes = parse_changes_csv(
        '"2026/icsa-26-344-01.json","2026-12-10T06:00:00Z"\n'
        '"2026/icsma-26-335-01.json","2026-12-10T06:00:00Z"\n'
        '"2024/icsa-24-030-01.json","2025-06-10T06:00:00Z"\n'
    )
    assert select_changes(changes) == ["2024/icsa-24-030-01.json", "2026/icsa-26-344-01.json"]
    assert select_changes(changes, since="2026-01-01") == ["2026/icsa-26-344-01.json"]
    state = {"2024/icsa-24-030-01.json": "2025-06-10T06:00:00Z"}
    assert select_changes(changes, state=state) == ["2026/icsa-26-344-01.json"]
    assert len(select_changes(changes, include_medical=True)) == 3


def test_advisory_command(samples, capsys):
    assert main(["advisory", str(samples / "advisories" / "icsa-24-116-01.json")]) == 0
    assert "RTU500" in capsys.readouterr().out
