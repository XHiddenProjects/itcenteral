"""Background operations: task runner, fleet scans, MDM policy enforcement and the scheduler."""
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import actions, ad, collectors, compliance, connectors, db, hooks, mobile, names, network, updater, vulns
from .errors import Reported, UserError, describe, diagnose, public_message
from .config import MAX_WORKERS

logger = logging.getLogger("itcenteral.ops")
_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="task")


def submit(kind: str, target: str, fn, actor: str = "system", device_id: int | None = None) -> int:
    tid = db.insert("tasks", kind=kind, target=target, status="queued", created_by=actor, created=time.time(), device_id=device_id)

    def wrapper():
        lines: list[str] = []

        def log(msg: str) -> None:
            lines.append(msg)
            db.update("tasks", tid, log="\n".join(lines)[-20000:])
        db.update("tasks", tid, status="running")
        try:
            fn(log)
            status = "done"
        except Reported as e:  # already diagnosed and logged with its reference
            log("ERROR: " + str(e))
            status = "failed"
        except Exception as e:  # noqa: BLE001 - surface any failure in the task log
            log("ERROR: " + describe(diagnose(e, f"task {tid} ({kind})")))
            status = "failed"
        db.update("tasks", tid, status=status, finished=time.time())
        if status == "failed":
            hooks.emit("task.failed", {"task_id": tid, "kind": kind, "target": target})
    _pool.submit(wrapper)
    return tid


def get_device(dev_id: int) -> dict:
    d = db.one("SELECT * FROM devices WHERE id=?", (dev_id,))
    if not d:
        raise UserError("Device not found")
    return d


# --------------------------------------------------------------------------- per-device operations
def _fail(dev_id: int, e: BaseException, what: str) -> Reported:
    """Record why a device operation failed (visible on the device page and in the task log)."""
    d = diagnose(e, f"{what} on device {dev_id}")
    db.update("devices", dev_id, last_error=json.dumps(d), last_error_at=time.time())
    hooks.emit("scan.failed", {"device_id": dev_id, "code": d["code"], "ref": d["ref"]})
    return Reported(describe(d))


def _set_status(d: dict, status: str) -> None:
    if d["status"] != status:
        hooks.emit("device.online" if status == "online" else "device.offline", {"device_id": d["id"], "name": d["name"]})


def inventory(dev_id: int, log) -> None:
    d = get_device(dev_id)
    if d["os_family"] in mobile.MOBILE_FAMILIES:
        res = compliance.evaluate(d)
        compliance.store(dev_id, res)
        log(f"[{d['name']}] mobile device: compliance {compliance.score(res)}% from the last reported posture (phones report via check-in)")
        return
    log(f"[{d['name']}] collecting inventory through the agent...")
    try:
        data = collectors.scan_device(d)
        d2 = get_device(dev_id)
        before = {r["check_id"]: r["result"] for r in db.q("SELECT check_id,result FROM compliance WHERE device_id=?", (dev_id,))}
        res = compliance.evaluate(d2)
        compliance.store(dev_id, res)
    except Exception as e:  # noqa: BLE001
        raise _fail(dev_id, e, "inventory scan") from None
    db.update("devices", dev_id, last_error=None, last_error_at=None)
    _set_status(d, "online")
    if before and any(before.get(r["check_id"]) not in (None, r["result"]) for r in res):
        hooks.emit("compliance.changed", {"device_id": dev_id, "name": d["name"], "score": compliance.score(res)})
    hooks.emit("scan.completed", {"device_id": dev_id, "name": d["name"], "kind": "inventory"})
    snapshot_metrics()
    log(f"[{d['name']}] {data['info'].get('os_name')} - {len(data['software'])} software items - compliance {compliance.score(res)}%")


def vuln_scan(dev_id: int, log) -> None:
    d = get_device(dev_id)
    if d["os_family"] in mobile.MOBILE_FAMILIES:
        log(f"[{d['name']}] package vulnerability scanning does not apply to phones; see the compliance checks instead")
        return
    log(f"[{d['name']}] vulnerability scan...")
    try:
        res = vulns.scan_device(d)
    except Exception as e:  # noqa: BLE001
        raise _fail(dev_id, e, "vulnerability scan") from None
    crit = db.one("SELECT COUNT(*) n FROM findings WHERE device_id=? AND status='open' AND severity='critical'", (dev_id,))["n"]
    hooks.emit("scan.completed", {"device_id": dev_id, "name": d["name"], "kind": "vulns", "findings": res["total"], "new": res["new"]})
    if res["new"] and crit:
        hooks.emit("finding.critical", {"device_id": dev_id, "name": d["name"], "critical": crit})
    snapshot_metrics()
    log(f"[{d['name']}] {res['total']} findings ({res['new']} new). {res['note']}")


def full_scan(dev_id: int, log) -> None:
    inventory(dev_id, log)
    vuln_scan(dev_id, log)


def fleet(op, dev_ids: list[int], log, workers: int = 8) -> None:
    ok = bad = 0

    def one(i):
        try:
            op(i, lambda m: log(m))
            return True
        except Exception as e:  # noqa: BLE001
            try:
                name = get_device(i)["name"]
            except Exception:
                name = str(i)
            msg = str(e) if isinstance(e, Reported) else describe(diagnose(e, f"fleet operation on {name}"))
            log(f"[{name}] FAILED: {msg}")
            return False
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for r in ex.map(one, dev_ids):
            ok += r
            bad += (not r)
    log(f"Finished: {ok} succeeded, {bad} failed")


# --------------------------------------------------------------------------- MDM policies
def apply_policy(policy_id: int, log) -> None:
    p = db.one("SELECT * FROM mdm_policies WHERE id=?", (policy_id,))
    if not p:
        raise UserError("Policy not found")
    checks = json.loads(p["checks"] or "[]")
    tags = {t.strip().lower() for t in (p["tag_filter"] or "").split(",") if t.strip()}
    devs = db.q("SELECT * FROM devices WHERE (?='' OR os_family=?)", (p["os_family"] or "", p["os_family"] or ""))
    if tags:
        devs = [d for d in devs if tags & {t.strip().lower() for t in (d["tags"] or "").split(",")}]
    log(f"Policy '{p['name']}': {len(devs)} device(s) in scope, {len(checks)} check(s)")
    for d in devs:
        if not d["last_scan"]:
            log(f"[{d['name']}] skipped - never inventoried")
            continue
        res = compliance.evaluate(d, [c for c in checks if c in compliance.CHECKS])
        failed = [r for r in res if r["result"] == "fail"]
        compliance.store(d["id"], res)
        if not failed:
            log(f"[{d['name']}] compliant")
            continue
        for r in failed:
            if p["auto_remediate"] and compliance.remediation_command(r["check_id"]):
                try:
                    out = actions.remediate(d, r["check_id"])
                    log(f"[{d['name']}] remediate {r['check_id']}: rc={out.rc}")
                except Exception as e:  # noqa: BLE001
                    logger.warning("remediation %s failed on %s: %r", r["check_id"], d["name"], e)
                    log(f"[{d['name']}] remediate {r['check_id']} FAILED: {public_message(e)}")
            else:
                log(f"[{d['name']}] NON-COMPLIANT {r['check_id']}: {r['detail']}")
        if p["auto_remediate"]:
            try:
                collectors.scan_device(get_device(d["id"]))
                compliance.store(d["id"], compliance.evaluate(get_device(d["id"]), checks))
            except Exception as e:  # noqa: BLE001
                logger.warning("policy re-check failed on %s: %r", d["name"], e)
                log(f"[{d['name']}] re-check failed: {public_message(e)}")


# --------------------------------------------------------------------------- scheduler
def _run_job(job: dict) -> None:
    params = json.loads(job["params"] or "{}")
    kind = job["kind"]

    def body(log):
        if kind in ("inventory", "vuln_scan", "full_scan"):
            ids = [d["id"] for d in db.q("SELECT id FROM devices")]
            tag = (params.get("tag") or "").lower()
            if tag:
                ids = [d["id"] for d in db.q("SELECT id,tags FROM devices") if tag in (d["tags"] or "").lower().split(",")]
            fleet({"inventory": inventory, "vuln_scan": vuln_scan, "full_scan": full_scan}[kind], ids, log)
        elif kind == "mdm_policy":
            apply_policy(int(params["policy_id"]), log)
        elif kind == "net_discover":
            found = network.discover(params["cidr"], progress=log)
            store_assets(found)
            log(f"{len(found)} hosts found")
        elif kind == "ad_audit":
            res = ad.audit()
            db.set_setting("ad_last_audit", {"ts": time.time(), "data": res})
            log("AD audit stored")
        elif kind == "update_check":
            log(json.dumps({k: v for k, v in updater.check().items() if k in ("latest", "available")}))
        else:
            raise UserError(f"Unknown job kind {kind}")
    submit(f"job:{kind}", job["name"] or kind, body)
    db.update("jobs", job["id"], last_run=time.time(), last_status="started")


def store_assets(found: list[dict]) -> list[dict]:
    """Upsert discovered hosts. Returns the ones that were never seen before."""
    now = time.time()
    new = []
    fam_label = {"windows": "Windows", "linux": "Linux/Unix", "macos": "macOS"}
    for h in found:
        vals = dict(hostname=names.short_name(h.get("hostname", "")), mac=h.get("mac", ""), os_guess=h.get("os_guess", ""),
                    ports=json.dumps(h.get("ports", [])), vendor=h.get("vendor", ""), last_seen=now)
        ex = db.one("SELECT id,mac,ports,hostname,vendor,os_guess FROM net_assets WHERE address=?", (h["address"],))
        dev = db.one("SELECT name, os_family FROM devices WHERE address=?", (h["address"],))
        if dev and vals["os_guess"] in ("", "Unknown") and dev["os_family"] in fam_label:  # a managed device is not a mystery
            vals["os_guess"] = fam_label[dev["os_family"]]
        if dev and not vals["hostname"]:
            vals["hostname"] = names.short_name(dev["name"])
        if ex:
            if not vals["mac"]:
                vals["mac"] = ex["mac"] or ""
            if not h.get("ports") and json.loads(ex["ports"] or "[]"):
                vals["ports"] = ex["ports"]  # a quiet scan must not erase what an earlier one found
            for k in ("hostname", "vendor"):
                if not vals[k]:
                    vals[k] = ex[k] or ""
            if vals["os_guess"] in ("", "Unknown") and ex["os_guess"]:
                vals["os_guess"] = ex["os_guess"]
            db.update("net_assets", ex["id"], **vals)
        else:
            db.insert("net_assets", address=h["address"], first_seen=now, **vals)
            new.append(h)
            hooks.emit("device.discovered", {"address": h["address"], "hostname": vals["hostname"], "os_guess": vals["os_guess"]})
    db.sync_assets()
    return new


_last_metric = 0.0


def snapshot_metrics(force: bool = False) -> None:
    """Record fleet totals for the dashboard trend charts (at most one row per 10 minutes)."""
    global _last_metric
    if not force and time.time() - _last_metric < 600:
        return
    _last_metric = time.time()
    try:
        sev = {r["severity"]: r["n"] for r in db.q("SELECT severity, COUNT(*) n FROM findings WHERE status='open' GROUP BY severity")}
        cp = db.one("SELECT SUM(result='pass') p, SUM(result='fail') f FROM compliance") or {}
        total = (cp.get("p") or 0) + (cp.get("f") or 0)
        dv = db.one("SELECT COUNT(*) n, SUM(status='online') o FROM devices")
        db.insert("metrics", ts=time.time(), devices=dv["n"], online=dv["o"] or 0, critical=sev.get("critical", 0), high=sev.get("high", 0),
                  medium=sev.get("medium", 0), low=sev.get("low", 0), compliance=round(100 * (cp.get("p") or 0) / total) if total else None)
        db.run("DELETE FROM metrics WHERE ts < ?", (time.time() - 400 * 86400,))
    except Exception:  # noqa: BLE001 - metrics are best-effort
        logger.debug("metrics snapshot failed", exc_info=True)


_mon_lock = threading.Lock()


def _monitor_tick() -> None:
    if not _mon_lock.acquire(blocking=False):  # a previous tick is still running
        return
    try:
        now = time.time()
        due = [m for m in db.q("SELECT * FROM monitors") if now - (m["last_check"] or 0) >= m["interval_s"]]

        def one(m):
            status, lat, detail = network.check_monitor(m["kind"], m["target"], m["port"])
            from . import serverops
            serverops.record_monitor(m, status)
            db.update("monitors", m["id"], status=status, latency_ms=lat, last_check=now, detail=detail,
                      last_change=now if status != m["status"] else m["last_change"])
        with ThreadPoolExecutor(max_workers=16) as ex:
            list(ex.map(one, due))
    finally:
        _mon_lock.release()


_started = False


def start_scheduler() -> None:
    global _started
    if _started:
        return
    _started = True

    def loop():
        while True:
            try:
                now = time.time()
                for j in db.q("SELECT * FROM jobs WHERE enabled=1"):
                    if now - (j["last_run"] or 0) >= j["interval_min"] * 60:
                        _run_job(j)
                _pool.submit(_monitor_tick)
                from . import live
                _pool.submit(live.tick)
                from . import workflows
                _pool.submit(workflows.tick)
                from . import agent, serverops
                _pool.submit(agent.tick)
                _pool.submit(serverops.tick)
                snapshot_metrics()
            except Exception:  # noqa: BLE001 - scheduler must never die
                logger.exception("scheduler iteration failed")
            time.sleep(30)
    threading.Thread(target=loop, daemon=True, name="scheduler").start()
