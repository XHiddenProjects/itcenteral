"""Background operations: task runner, fleet scans, MDM policy enforcement and the scheduler."""
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import actions, ad, collectors, compliance, connectors, db, network, updater, vulns
from .errors import UserError, public_message
from .config import MAX_WORKERS

logger = logging.getLogger("itcenteral.ops")
_pool = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="task")


def submit(kind: str, target: str, fn, actor: str = "system") -> int:
    tid = db.insert("tasks", kind=kind, target=target, status="queued", created_by=actor, created=time.time())

    def wrapper():
        lines: list[str] = []

        def log(msg: str) -> None:
            lines.append(msg)
            db.update("tasks", tid, log="\n".join(lines)[-20000:])
        db.update("tasks", tid, status="running")
        try:
            fn(log)
            status = "done"
        except Exception as e:  # noqa: BLE001 - surface any failure in the task log
            logger.exception("task %s (%s) failed", tid, kind)
            log("ERROR: " + public_message(e))
            status = "failed"
        db.update("tasks", tid, status=status, finished=time.time())
    _pool.submit(wrapper)
    return tid


def get_device(dev_id: int) -> dict:
    d = db.one("SELECT * FROM devices WHERE id=?", (dev_id,))
    if not d:
        raise UserError("Device not found")
    return d


# --------------------------------------------------------------------------- per-device operations
def inventory(dev_id: int, log) -> None:
    d = get_device(dev_id)
    log(f"[{d['name']}] collecting inventory over {d['protocol']}...")
    data = collectors.scan_device(d)
    d = get_device(dev_id)
    res = compliance.evaluate(d)
    compliance.store(dev_id, res)
    log(f"[{d['name']}] {data['info'].get('os_name')} - {len(data['software'])} software items - compliance {compliance.score(res)}%")


def vuln_scan(dev_id: int, log) -> None:
    d = get_device(dev_id)
    log(f"[{d['name']}] vulnerability scan...")
    res = vulns.scan_device(d)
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
            logger.warning("fleet operation failed for %s: %r", name, e)
            log(f"[{name}] FAILED: {public_message(e)}")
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


def store_assets(found: list[dict]) -> None:
    now = time.time()
    for h in found:
        ex = db.one("SELECT id FROM net_assets WHERE address=?", (h["address"],))
        vals = dict(hostname=h.get("hostname", ""), mac=h.get("mac", ""), os_guess=h.get("os_guess", ""),
                    ports=json.dumps(h.get("ports", [])), last_seen=now)
        if ex:
            db.update("net_assets", ex["id"], **vals)
        else:
            db.insert("net_assets", address=h["address"], first_seen=now, **vals)


_mon_lock = threading.Lock()


def _monitor_tick() -> None:
    if not _mon_lock.acquire(blocking=False):  # a previous tick is still running
        return
    try:
        now = time.time()
        due = [m for m in db.q("SELECT * FROM monitors") if now - (m["last_check"] or 0) >= m["interval_s"]]

        def one(m):
            status, lat, detail = network.check_monitor(m["kind"], m["target"], m["port"])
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
            except Exception:  # noqa: BLE001 - scheduler must never die
                pass
            time.sleep(30)
    threading.Thread(target=loop, daemon=True, name="scheduler").start()
