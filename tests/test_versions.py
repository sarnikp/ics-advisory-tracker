import pytest

from ics_advisory_tracker.versions import Version, VersionRange


@pytest.mark.parametrize(
    "a,b",
    [("V4.7", "4.7.0"), ("v3.71", "3.71"), ("4.7", "4.7.0.0")],
)
def test_equal_versions(a, b):
    assert Version(a) == Version(b)


@pytest.mark.parametrize(
    "lo,hi",
    [("4.6.1", "V4.7"), ("3.60", "3.71"), ("12.0.9", "12.0.14"), ("1.58K", "1.58L"), ("2.3.8", "2.4.0")],
)
def test_ordering(lo, hi):
    assert Version(lo) < Version(hi)


@pytest.mark.parametrize(
    "rng,version,expected",
    [
        ("<V4.7", "V4.6.1", True),
        ("<V4.7", "V4.7", False),
        ("<=4.1.5", "4.1.5", True),
        ("<=4.1.5", "4.1.6", False),
        ("vers:intdot/<4.3.10", "4.3.9", True),
        ("vers:intdot/<4.3.10", "4.3.10", False),
        (">=12.0.1|<=12.0.14", "12.0.7", True),
        (">=12.0.1|<=12.0.14", "12.2.1", False),
        (">=V34.00|<=V34.03", "V34.02", True),
        ("vers:all/*", "anything", True),
        ("vers:all/*", None, True),
        ("vers:all/<=9.8", "9.7", True),
        ("v12.0", "12.0", True),
        ("v12.0", "13.0", False),
        ("<V4.7", None, None),
        ("<V4.7", "", None),
        ("<=B13__without_Special_Modification_Patch_BRD", "B12", None),
        ("<IP8_SR4", "4.2", None),
    ],
)
def test_range_contains(rng, version, expected):
    assert VersionRange.parse(rng).contains(version) is expected


def test_exact_product_version():
    vr = VersionRange.parse("V36.00", exact=True)
    assert vr.contains("36.0") is True
    assert vr.contains("V35.01") is False


def test_textual_equality_for_non_numeric():
    vr = VersionRange.parse("2023_R2_Hotfix_282807", exact=True)
    assert vr.contains("2023 R2 Hotfix 282807") is True
