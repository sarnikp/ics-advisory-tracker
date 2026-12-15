"""Render findings as JSON, CSV, Markdown or a self-contained HTML page."""

from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .matcher import Finding
from .prioritize import PRIORITY_LABELS


def _row(f: Finding) -> dict:
    return {
        "priority": f.priority,
        "risk_score": f.risk_score,
        "asset_id": f.asset.asset_id,
        "asset_name": f.asset.name,
        "site": f.asset.site,
        "zone": f.asset.zone,
        "vendor": f.asset.vendor,
        "model": f.asset.model,
        "installed_version": f.asset.version,
        "advisory": f.advisory.id,
        "advisory_title": f.advisory.title,
        "advisory_url": f.advisory.url,
        "advisory_updated": f.advisory.current_release[:10],
        "cve": f.vulnerability.cve,
        "cwe": f.vulnerability.cwe or "",
        "cvss": f.cvss_score,
        "cvss_vector": f.cvss_vector or "",
        "kev": bool(f.kev),
        "kev_due_date": (f.kev or {}).get("dueDate", ""),
        "epss": f.epss,
        "epss_percentile": f.epss_percentile,
        "affected_product": f.product.full_name or f.product.name,
        "affected_versions": f.product.version.raw,
        "fixed_in": "; ".join(f.fixed_in),
        "match_method": f.match_method,
        "version_status": f.version_status,
        "remediation": f.remediation,
        "reasons": "; ".join(f.reasons or []),
    }


def summary(findings: list[Finding], assets_total: int, advisories_total: int) -> dict:
    by_pri = Counter(f.priority for f in findings)
    return {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "assets_scanned": assets_total,
        "advisories_scanned": advisories_total,
        "findings": len(findings),
        "affected_assets": len({f.asset.asset_id for f in findings}),
        "unique_cves": len({f.vulnerability.cve for f in findings}),
        "kev_findings": sum(1 for f in findings if f.kev),
        "unverified_findings": sum(1 for f in findings if f.version_status != "affected"),
        "by_priority": {p: by_pri.get(p, 0) for p in ("P1", "P2", "P3", "P4")},
    }


def to_json(findings: list[Finding], meta: dict) -> str:
    return json.dumps({"summary": meta, "findings": [_row(f) for f in findings]}, indent=2)


def to_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    rows = [_row(f) for f in findings]
    if not rows:
        return ""
    fields = list(rows[0])
    w = csv.DictWriter(buf, fieldnames=fields)
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def to_markdown(findings: list[Finding], meta: dict) -> str:
    out = ["# ICS advisory exposure report", ""]
    out.append(
        f"Generated {meta['generated']} from {meta['advisories_scanned']} CISA ICS advisories "
        f"and {meta['assets_scanned']} inventory assets."
    )
    out.append("")
    out.append(
        f"**{meta['findings']} findings** on **{meta['affected_assets']} assets** "
        f"({meta['unique_cves']} unique CVEs, {meta['kev_findings']} in CISA KEV, "
        f"{meta['unverified_findings']} need version verification)."
    )
    out.append("")
    out.append("| Priority | Meaning | Findings |")
    out.append("|---|---|---|")
    for p, n in meta["by_priority"].items():
        out.append(f"| {p} | {PRIORITY_LABELS[p]} | {n} |")
    out.append("")
    out.append("## Worklist")
    out.append("")
    out.append("| Pri | Score | Asset | Installed | Advisory | CVE | CVSS | KEV | EPSS | Fixed in | Match |")
    out.append("|---|---|---|---|---|---|---|---|---|---|---|")
    for f in findings:
        r = _row(f)
        epss = f"{r['epss']:.3f}" if r["epss"] is not None else ""
        match = r["match_method"] + ("" if r["version_status"] == "affected" else " (verify version)")
        out.append(
            "| "
            + " | ".join(
                _md_escape(x)
                for x in (
                    r["priority"],
                    r["risk_score"],
                    f"{r['asset_id']} {r['asset_name']}",
                    f"{r['model']} {r['installed_version']}".strip(),
                    f"[{r['advisory']}]({r['advisory_url']})",
                    r["cve"],
                    r["cvss"] if r["cvss"] is not None else "",
                    "yes" if r["kev"] else "",
                    epss,
                    r["fixed_in"] or "see advisory",
                    match,
                )
            )
            + " |"
        )
    out.append("")
    out.append("## By asset")
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        grouped[f.asset.asset_id].append(f)
    for aid, fs in grouped.items():
        a = fs[0].asset
        out.append("")
        out.append(f"### {aid} {a.name}")
        out.append(f"{a.vendor} {a.model} {a.version} | zone {a.zone or '?'} | criticality {a.criticality}")
        out.append("")
        for f in fs:
            out.append(f"- **{f.priority}** {f.vulnerability.cve} ({f.advisory.id}): {'; '.join(f.reasons or [])}")
            if f.remediation:
                out.append(f"  - {f.remediation}")
    out.append("")
    out.append(
        "_Advisory data: CISA ICS advisories (CSAF), CISA KEV, FIRST EPSS. "
        "Matches marked 'verify version' could not be confirmed automatically._"
    )
    return "\n".join(out) + "\n"


_CSS = """
:root{--bg:#fff;--fg:#1d2433;--muted:#5b6475;--line:#e3e6ec;--p1:#b42318;--p2:#c4540a;--p3:#a17c00;--p4:#4a5568;--chip:#f3f4f7}
@media (prefers-color-scheme:dark){:root{--bg:#14161b;--fg:#e6e8ee;--muted:#9aa3b2;--line:#2a2e37;--chip:#1f232b;--p1:#f97066;--p2:#fb9a52;--p3:#e8c33d;--p4:#a0aec0}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1280px;margin:0 auto;padding:28px 20px 60px}h1{font-size:22px;margin:0 0 4px}.sub{color:var(--muted);margin:0 0 20px}
.tiles{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:20px}.tile{border:1px solid var(--line);border-radius:8px;padding:10px 14px;min-width:130px}
.tile b{display:block;font-size:22px}.tile span{color:var(--muted);font-size:12px}
.controls{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0 12px}input,select{font:inherit;padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--muted);cursor:pointer;user-select:none;white-space:nowrap}td.num{text-align:right;font-variant-numeric:tabular-nums}
.pri{font-weight:700}.P1{color:var(--p1)}.P2{color:var(--p2)}.P3{color:var(--p3)}.P4{color:var(--p4)}
.chip{display:inline-block;background:var(--chip);border-radius:10px;padding:0 7px;font-size:12px;margin:1px 0}
details summary{cursor:pointer;color:var(--muted)}a{color:inherit}footer{color:var(--muted);font-size:12px;margin-top:24px}
"""

_JS = """
const q=document.getElementById('q'),p=document.getElementById('p'),rows=[...document.querySelectorAll('tbody tr')];
function f(){const t=q.value.toLowerCase(),pv=p.value;rows.forEach(r=>{r.hidden=!((!pv||r.dataset.p===pv)&&r.textContent.toLowerCase().includes(t))})}
q.oninput=f;p.onchange=f;
document.querySelectorAll('th').forEach((th,i)=>th.onclick=()=>{const tb=th.closest('table').tBodies[0],asc=th.dataset.s!=='a';th.dataset.s=asc?'a':'d';
[...tb.rows].sort((a,b)=>{const x=a.cells[i].dataset.v??a.cells[i].textContent,y=b.cells[i].dataset.v??b.cells[i].textContent;const nx=parseFloat(x),ny=parseFloat(y);
const c=(!isNaN(nx)&&!isNaN(ny))?nx-ny:x.localeCompare(y);return asc?c:-c}).forEach(r=>tb.appendChild(r))});
"""


def to_html(findings: list[Finding], meta: dict) -> str:
    e = html.escape
    tiles = [
        (meta["findings"], "findings"),
        (meta["affected_assets"], f"of {meta['assets_scanned']} assets affected"),
        (meta["by_priority"]["P1"], "P1 act now"),
        (meta["kev_findings"], "in CISA KEV"),
        (meta["unverified_findings"], "need version check"),
        (meta["advisories_scanned"], "advisories scanned"),
    ]
    tile_html = "".join(f'<div class="tile"><b>{n}</b><span>{e(lbl)}</span></div>' for n, lbl in tiles)
    body = []
    for f in findings:
        r = _row(f)
        epss = f"{r['epss']:.3f}" if r["epss"] is not None else ""
        chips = "".join(
            f'<span class="chip">{e(c)}</span> '
            for c in (["KEV due " + r["kev_due_date"]] if r["kev"] else [])
            + ([r["match_method"]])
            + (["verify version"] if r["version_status"] != "affected" else [])
        )
        body.append(
            f'<tr data-p="{r["priority"]}">'
            f'<td class="pri {r["priority"]}">{r["priority"]}</td>'
            f'<td class="num">{r["risk_score"]}</td>'
            f"<td><b>{e(r['asset_id'])}</b> {e(r['asset_name'])}<br><small>{e(r['site'])} {e(r['zone'])}</small></td>"
            f"<td>{e(r['vendor'])} {e(r['model'])}<br><small>installed {e(r['installed_version'] or 'unknown')}</small></td>"
            f'<td><a href="{e(r["advisory_url"])}">{e(r["advisory"])}</a><br><small>{e(r["advisory_title"])}</small></td>'
            f"<td>{e(r['cve'])}<br><small>{e(r['cwe'])}</small></td>"
            f'<td class="num">{"" if r["cvss"] is None else r["cvss"]}</td>'
            f'<td class="num">{epss}</td>'
            f"<td><small>affected {e(r['affected_versions'])}</small><br>{e(r['fixed_in']) and 'fixed ' + e(r['fixed_in'])}</td>"
            f"<td>{chips}<details><summary>why</summary><small>{e(r['reasons'])}<br>{e(r['remediation'])}</small></details></td>"
            "</tr>"
        )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ICS advisory exposure report</title><style>{_CSS}</style></head>
<body><main>
<h1>ICS advisory exposure report</h1>
<p class="sub">Generated {e(meta["generated"])} &middot; CISA ICS advisories (CSAF) matched against the asset inventory, prioritised with CVSS, CISA KEV and EPSS.</p>
<div class="tiles">{tile_html}</div>
<div class="controls"><input id="q" placeholder="Filter by asset, CVE, vendor..." size="36">
<select id="p"><option value="">All priorities</option>{"".join(f'<option value="{p}">{p} {PRIORITY_LABELS[p]} ({n})</option>' for p, n in meta["by_priority"].items())}</select></div>
<table><thead><tr><th>Pri</th><th>Score</th><th>Asset</th><th>Product</th><th>Advisory</th><th>CVE</th><th>CVSS</th><th>EPSS</th><th>Versions</th><th>Notes</th></tr></thead>
<tbody>{"".join(body)}</tbody></table>
<footer>Scores are a transparent sum (see README). "verify version" means the asset matched an affected product but its installed version could not be confirmed inside the affected range.</footer>
</main><script>{_JS}</script></body></html>
"""
