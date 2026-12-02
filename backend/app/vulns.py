"""Vulnerability engine: OSV.dev package matching, CISA KEV enrichment, EOL detection, pending OS updates."""
import datetime as dt
import json
import logging
import re
import time

import requests

from . import connectors, db

logger = logging.getLogger("itcenteral.vulns")

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# Bundled end-of-life table (date support ended / ends). Keep updated each release; endoflife.date is queried
# opportunistically at runtime when reachable. (family, match-substring) -> ISO date
EOL = [
    ("windows", "Server 2008", "2020-01-14"), ("windows", "Server 2012", "2023-10-10"),
    ("windows", "Windows 7", "2020-01-14"), ("windows", "Windows 8", "2023-01-10"),
    ("windows", "Windows 10", "2025-10-14"), ("windows", "Server 2016", "2027-01-12"),
    ("windows", "Server 2019", "2029-01-09"),
    ("linux", "ubuntu:16.04", "2021-04-30"), ("linux", "ubuntu:18.04", "2023-05-31"),
    ("linux", "ubuntu:20.04", "2025-05-31"), ("linux", "ubuntu:22.04", "2027-06-01"),
    ("linux", "debian:9", "2022-06-30"), ("linux", "debian:10", "2024-06-30"), ("linux", "debian:11", "2026-08-31"),
    ("linux", "centos:7", "2024-06-30"), ("linux", "centos:8", "2021-12-31"), ("linux", "rhel:7", "2024-06-30"),
    ("linux", "rocky:8", "2029-05-31"), ("linux", "almalinux:8", "2029-03-01"),
]


# --------------------------------------------------------------------------- helpers
def _sev_from_cvss(score: float | None) -> str:
    if score is None:
        return "medium"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def load_kev() -> set[str]:
    cached = db.get_setting("kev_cache")
    if cached and time.time() - cached["ts"] < 86400:
        return set(cached["ids"])
    try:
        r = requests.get(KEV_URL, timeout=20)
        r.raise_for_status()
        ids = [v["cveID"] for v in r.json().get("vulnerabilities", [])]
        db.set_setting("kev_cache", {"ts": time.time(), "ids": ids})
        return set(ids)
    except Exception:
        return set(cached["ids"]) if cached else set()


def osv_ecosystem(info: dict) -> str | None:
    oid, ver = info.get("os_id", ""), info.get("os_version", "")
    major = ver.split(".")[0]
    if oid == "ubuntu":
        return f"Ubuntu:{ver}"
    if oid == "debian":
        return f"Debian:{major}"
    if oid == "alpine":
        return "Alpine:v" + ".".join(ver.split(".")[:2])
    if oid in ("rocky", "almalinux"):
        return ("Rocky Linux" if oid == "rocky" else "AlmaLinux") + f":{major}"
    return None


def _cvss_from_vuln(v: dict) -> float | None:
    for s in v.get("severity", []) or []:
        sc = s.get("score", "")
        m = re.search(r"CVSS:3\.\d/.*", sc)
        if m:
            return _approx_cvss3(sc)
        try:
            return float(sc)
        except ValueError:
            pass
    return None


def _approx_cvss3(vector: str) -> float | None:
    """Compute CVSS v3.x base score from a vector string."""
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        ac = {"L": .77, "H": .44}[m["AC"]]
        scope_changed = m["S"] == "C"
        pr = {"N": .85, "L": (.68 if scope_changed else .62), "H": (.5 if scope_changed else .27)}[m["PR"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        cia = {"H": .56, "L": .22, "N": 0}
        iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
        impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * av * ac * pr * ui
        if impact <= 0:
            return 0.0
        raw = min(1.08 * (impact + expl), 10) if scope_changed else min(impact + expl, 10)
        return round(-(-raw * 10 // 1) / 10, 1)  # round up to 1 decimal
    except (KeyError, ValueError):
        return None


def _vuln_detail(vid: str) -> dict | None:
    row = db.one("SELECT * FROM vuln_cache WHERE id=?", (vid,))
    if row and time.time() - row["fetched"] < 7 * 86400:
        return json.loads(row["data"])
    try:
        r = requests.get(OSV_VULN + vid, timeout=15)
        if r.status_code != 200:
            return None
        data = r.json()
        db.run("INSERT OR REPLACE INTO vuln_cache(id,data,fetched) VALUES(?,?,?)", (vid, json.dumps(data), time.time()))
        return data
    except Exception:
        return None


def _fixed_version(v: dict, pkg: str) -> str:
    for a in v.get("affected", []) or []:
        if a.get("package", {}).get("name") != pkg:
            continue
        for rg in a.get("ranges", []) or []:
            for ev in rg.get("events", []) or []:
                if "fixed" in ev:
                    return ev["fixed"]
    return ""


# --------------------------------------------------------------------------- package scan
def scan_packages(device: dict, max_vulns: int = 400) -> tuple[list[dict], str]:
    info = json.loads(device["info"] or "{}")
    eco = osv_ecosystem(info) if device["os_family"] == "linux" else None
    if not eco:
        return [], "Package matching is available for Debian/Ubuntu/Alpine/Rocky/AlmaLinux (OSV). " \
                   "Windows/macOS rely on OS update + configuration checks."
    sw = db.q("SELECT name, source_name, source_version, version FROM software WHERE device_id=?", (device["id"],))
    uniq = {}
    for s in sw:
        key = (s["source_name"] or s["name"], s["source_version"] or s["version"])
        uniq[key] = s["name"]
    keys = list(uniq)
    hits: dict[tuple, list[str]] = {}
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        body = {"queries": [{"package": {"name": n, "ecosystem": eco}, "version": v} for n, v in chunk]}
        try:
            r = requests.post(OSV_BATCH, json=body, timeout=60)
            r.raise_for_status()
        except Exception as e:
            logger.warning("OSV lookup failed: %r", e)
            return [], "OSV lookup failed (network error or API unavailable); package CVEs were not checked"
        for key, res in zip(chunk, r.json().get("results", [])):
            ids = [v["id"] for v in res.get("vulns", [])]
            if ids:
                hits[key] = ids
    kev = load_kev()
    findings, fetched = [], 0
    for (pkg, ver), ids in hits.items():
        for vid in ids:
            if fetched >= max_vulns:
                break
            v = _vuln_detail(vid)
            fetched += 1
            if not v:
                continue
            cves = [a for a in v.get("aliases", []) if a.startswith("CVE-")] or ([vid] if vid.startswith("CVE-") else [])
            cvss = _cvss_from_vuln(v)
            sev = (v.get("database_specific", {}) or {}).get("severity", "").lower() or _sev_from_cvss(cvss)
            sev = {"moderate": "medium", "important": "high"}.get(sev, sev)
            if sev not in SEV_ORDER:
                sev = _sev_from_cvss(cvss)
            findings.append({"kind": "package", "ref": cves[0] if cves else vid, "title": (v.get("summary") or vid)[:200],
                             "severity": sev, "cvss": cvss, "package": pkg, "installed": ver,
                             "fixed": _fixed_version(v, pkg), "kev": int(any(c in kev for c in cves)),
                             "detail": f"{vid}; aliases: {', '.join(cves) or '-'}"})
    return findings, f"Checked {len(keys)} packages against OSV ({eco}); {len(findings)} advisories matched."


# --------------------------------------------------------------------------- OS-level findings
def eol_findings(device: dict) -> list[dict]:
    info = json.loads(device["info"] or "{}")
    today = dt.date.today()
    if device["os_family"] == "linux":
        ident = f"{info.get('os_id', '')}:{info.get('os_version', '')}"
        ident_major = f"{info.get('os_id', '')}:{(info.get('os_version', '') or '').split('.')[0]}"
        cands = [ident, ident_major]
    else:
        ident, cands = info.get("os_name", ""), [info.get("os_name", "")]
    out = []
    for fam, pat, date in EOL:
        if fam != device["os_family"]:
            continue
        if any(pat.lower() in c.lower() for c in cands if c):
            d = dt.date.fromisoformat(date)
            days = (d - today).days
            if days < 0:
                out.append({"kind": "eol", "ref": f"EOL-{pat}", "title": f"{info.get('os_name', ident)} reached end of support on {date}",
                            "severity": "high", "cvss": None, "package": "operating-system", "installed": info.get("os_version", ""),
                            "fixed": "Upgrade to a supported release", "kev": 0, "detail": "No further security patches expected."})
            elif days < 180:
                out.append({"kind": "eol", "ref": f"EOL-{pat}", "title": f"{info.get('os_name', ident)} support ends {date} ({days} days)",
                            "severity": "medium", "cvss": None, "package": "operating-system", "installed": info.get("os_version", ""),
                            "fixed": "Plan upgrade", "kev": 0, "detail": ""})
    return out


WIN_UPDATES_PS = r"""
$ProgressPreference='SilentlyContinue'
try {
 $s=New-Object -ComObject Microsoft.Update.Session; $r=$s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0")
 @($r.Updates | % { @{title=$_.Title; kb=($_.KBArticleIDs -join ','); sev=[string]$_.MsrcSeverity} }) | ConvertTo-Json -Compress
} catch { '[]' }
"""


def pending_os_updates(device: dict, conn) -> list[dict]:
    out = []
    if device["os_family"] == "windows":
        r = conn.run(WIN_UPDATES_PS, timeout=300)
        try:
            items = json.loads(r.out.strip() or "[]")
            items = items if isinstance(items, list) else [items]
        except ValueError:
            items = []
        for u in items:
            sev = (u.get("sev") or "").lower()
            sev = sev if sev in SEV_ORDER else "medium"
            out.append({"kind": "os-update", "ref": u.get("kb") or u["title"][:40], "title": u["title"][:200], "severity": sev,
                        "cvss": None, "package": "windows-update", "installed": "", "fixed": u.get("kb", ""), "kev": 0,
                        "detail": "Pending Windows update"})
    elif device["os_family"] == "macos":
        r = conn.run("softwareupdate -l 2>&1", timeout=300, sudo=True)
        for m in re.finditer(r"\* Label: (.+)\n\s*Title: ([^,]+), Version: ([^,]+)", r.out):
            out.append({"kind": "os-update", "ref": m.group(1).strip(), "title": m.group(2).strip(), "severity": "medium",
                        "cvss": None, "package": "softwareupdate", "installed": "", "fixed": m.group(3).strip(), "kev": 0,
                        "detail": "Pending macOS update"})
    return out


def compliance_findings(device: dict) -> list[dict]:
    rows = db.q("SELECT * FROM compliance WHERE device_id=? AND result='fail'", (device["id"],))
    return [{"kind": "config", "ref": r["check_id"], "title": r["title"], "severity": r["severity"], "cvss": None,
             "package": "configuration", "installed": "", "fixed": "See remediation", "kev": 0, "detail": r["detail"] or ""}
            for r in rows]


# --------------------------------------------------------------------------- persistence + orchestration
def store_findings(device_id: int, findings: list[dict]) -> dict:
    now = time.time()
    seen = set()
    new = 0
    for f in findings:
        key = (f["kind"], f["ref"], f["package"])
        seen.add(key)
        ex = db.one("SELECT id,status FROM findings WHERE device_id=? AND kind=? AND ref=? AND package=?",
                    (device_id, *key))
        if ex:
            db.run("""UPDATE findings SET title=?,severity=?,cvss=?,installed=?,fixed=?,kev=?,detail=?,last_seen=?,
                      status=CASE WHEN status='resolved' THEN 'open' ELSE status END WHERE id=?""",
                   (f["title"], f["severity"], f["cvss"], f["installed"], f["fixed"], f["kev"], f["detail"], now, ex["id"]))
        else:
            new += 1
            db.insert("findings", device_id=device_id, first_seen=now, last_seen=now, status="open", **f)
    # anything previously open that was not seen this run is resolved
    for r in db.q("SELECT id,kind,ref,package FROM findings WHERE device_id=? AND status IN ('open')", (device_id,)):
        if (r["kind"], r["ref"], r["package"]) not in seen:
            db.update("findings", r["id"], status="resolved", last_seen=now)
    return {"total": len(findings), "new": new}


def scan_device(device: dict) -> dict:
    """Full vulnerability scan. Requires a previously collected inventory (run inventory first)."""
    if not device.get("last_scan"):
        raise connectors.ConnectError("Run an inventory scan on this device first")
    findings, note = scan_packages(device)
    findings += eol_findings(device) + compliance_findings(device)
    if device["os_family"] in ("windows", "macos"):
        c = connectors.connect(device)
        try:
            findings += pending_os_updates(device, c)
        finally:
            c.close()
    res = store_findings(device["id"], findings)
    res["note"] = note
    return res
