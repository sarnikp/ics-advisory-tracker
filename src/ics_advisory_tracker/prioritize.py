"""Turn findings into a ranked worklist.

The score is a transparent sum, not a black box. Each finding carries the
list of reasons that produced its score so an engineer can argue with it.

    score = CVSS x 5                       (0-50)
          + 30 if in CISA KEV (+5 if used in ransomware campaigns)
          + EPSS percentile x 15           (0-15)
          + exposure adjustment            (-5 .. +15)
    score x asset criticality weight       (0.8 low .. 1.25 critical)
    score x 0.9 if the version could not be confirmed
    capped at 100

Priority tiers:

    P1  score >= 70, or a confirmed KEV hit       act now
    P2  score >= 50 (KEV hits are never below P2) plan in next maintenance window
    P3  score >= 30                               mitigate / monitor
    P4  everything else                           track
"""

from __future__ import annotations

from .matcher import Finding

PRIORITY_LABELS = {
    "P1": "Act now",
    "P2": "Next maintenance window",
    "P3": "Mitigate and monitor",
    "P4": "Track",
}


def _attack_vector(vector: str | None) -> str | None:
    if not vector:
        return None
    for part in vector.split("/"):
        if part.startswith("AV:"):
            return part[3:]
    return None


def score_finding(f: Finding, kev: dict[str, dict], epss: dict[str, tuple[float, float]]) -> Finding:
    reasons: list[str] = []
    score = 0.0
    cvss = f.cvss_score
    if cvss is not None:
        score += cvss * 5
        reasons.append(f"CVSS {cvss:.1f}")
    else:
        score += 25
        reasons.append("no CVSS in advisory (assumed 5.0)")

    k = kev.get(f.vulnerability.cve)
    if k:
        f.kev = k
        score += 30
        reasons.append(f"in CISA KEV since {k.get('dateAdded', '?')}")
        if str(k.get("knownRansomwareCampaignUse", "")).lower() == "known":
            score += 5
            reasons.append("known ransomware use")

    e = epss.get(f.vulnerability.cve)
    if e:
        f.epss, f.epss_percentile = e
        score += e[1] * 15
        reasons.append(f"EPSS {e[0]:.3f} (p{e[1] * 100:.0f})")

    av = _attack_vector(f.cvss_vector)
    level = f.asset.purdue_level
    if av == "N":
        if f.asset.internet_exposed:
            score += 15
            reasons.append("network-exploitable and asset is internet exposed")
        elif level is not None and level >= 3:
            score += 5
            reasons.append(f"network-exploitable at Purdue level {level:g}")
    elif av in ("L", "P"):
        score -= 5
        reasons.append("requires local or physical access")

    w = f.asset.criticality_weight
    if w != 1.0:
        score *= w
        reasons.append(f"asset criticality {f.asset.criticality} (x{w:g})")

    if f.version_status != "affected":
        score *= 0.9
        reasons.append("version not confirmed: verify manually")

    score = max(0.0, min(100.0, score))
    f.risk_score = round(score, 1)

    if score >= 70 or (k and f.version_status == "affected"):
        f.priority = "P1"
    elif score >= 50 or k:
        f.priority = "P2"
    elif score >= 30:
        f.priority = "P3"
    else:
        f.priority = "P4"
    f.reasons = reasons
    return f


def prioritize(findings: list[Finding], kev: dict | None = None, epss: dict | None = None) -> list[Finding]:
    kev = kev or {}
    epss = epss or {}
    for f in findings:
        score_finding(f, kev, epss)
    return sorted(
        findings,
        key=lambda f: (f.priority, -f.risk_score, f.asset.asset_id, f.vulnerability.cve),
    )
