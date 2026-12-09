"""Workflows: ordered steps that run by hand, on a schedule or when something happens.

Steps: run an action on devices, scan devices, open a ticket, send a notification (through the webhooks you set up), wait,
or stop for a person to approve. A run stops at an approval step and carries on (or ends) when someone answers it.
What a workflow may do is checked when it is saved against the privileges of the person saving it, and the same steps run
every time, so starting one needs only the privilege to run workflows."""
import json
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import actions, db, hooks, ops, roles
from .errors import UserError

logger = logging.getLogger("itcenteral.workflows")
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="workflow")
_lock = threading.Lock()
_cur = threading.local()  # the step the current worker thread is running, so log lines land under that step

STEP_TYPES = {
    "action": "Run an action on devices",
    "scan": "Scan devices",
    "ticket": "Open a helpdesk ticket",
    "notify": "Send a notification (webhooks)",
    "wait": "Wait",
    "approval": "Wait for a person to approve",
}
TRIGGERS = {"manual": "Started by hand", "schedule": "Runs on a schedule", "event": "Runs when an event happens"}
MAX_STEPS = 30
MAX_DEVICES = 200
EVENT_COOLDOWN = 60  # seconds between event-started runs of one workflow, so a noisy event cannot flood
NO_TRIGGER = ("workflow.",)  # workflows never start from their own events


def _json(v, default):
    try:
        return json.loads(v) if v else default
    except ValueError:
        return default


# ------------------------------------------------------------------ validation
def clean(body: dict, actor: dict) -> dict:
    """Validate a workflow definition and the actor's right to define it. Returns the row values."""
    name = str(body.get("name", "")).strip()
    if not (1 <= len(name) <= 80):
        raise UserError("Give the workflow a name (up to 80 characters)")
    trigger = body.get("trigger", "manual")
    if trigger not in TRIGGERS:
        raise UserError("Unknown trigger")
    minutes = int(body.get("schedule_minutes") or 0)
    event = str(body.get("event") or "")
    days = sorted({int(d) for d in (body.get("schedule_days") or []) if str(d).isdigit() and 0 <= int(d) <= 6})
    at = str(body.get("schedule_time") or "").strip()
    if at and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", at):
        raise UserError("Time of day must look like 08:30")
    if trigger == "schedule" and not at and not (5 <= minutes <= 525600):
        raise UserError("Run every 5 minutes to 1 year, or choose a time of day")
    if trigger == "event" and (event not in hooks.EVENTS or event.startswith(NO_TRIGGER)):
        raise UserError("Choose an event")
    steps = body.get("steps") or []
    if not (1 <= len(steps) <= MAX_STEPS):
        raise UserError(f"A workflow needs 1 to {MAX_STEPS} steps")
    out = [_clean_step(s, actor, i + 1) for i, s in enumerate(steps)]
    return {"name": name, "description": str(body.get("description", ""))[:300], "trigger": trigger,
            "schedule_minutes": minutes if trigger == "schedule" else 0,
            "schedule_days": ",".join(map(str, days)) if trigger == "schedule" else "",
            "schedule_time": at if trigger == "schedule" else "", "event": event if trigger == "event" else "",
            "enabled": int(bool(body.get("enabled", True))), "steps": json.dumps(out)}


def _targets(t, n):
    t = t if isinstance(t, dict) else {}
    kind = t.get("type", "devices")
    if kind == "devices":
        ids = [int(i) for i in (t.get("ids") or [])][:MAX_DEVICES]
        if not ids:
            raise UserError(f"Step {n}: choose at least one device")
        return {"type": "devices", "ids": ids}
    if kind == "tag":
        tag = str(t.get("tag", "")).strip()[:40]
        if not tag:
            raise UserError(f"Step {n}: enter a tag")
        return {"type": "tag", "tag": tag}
    if kind == "os":
        if t.get("os") not in ("windows", "linux", "macos", "android", "ios"):
            raise UserError(f"Step {n}: choose an operating system")
        return {"type": "os", "os": t["os"]}
    if kind in ("all", "event_device"):
        return {"type": kind}
    raise UserError(f"Step {n}: unknown target")


def _need(actor: dict, priv: str, n: int, what: str) -> None:
    if not roles.has(actor, priv):
        raise UserError(f"Step {n}: you need the privilege to {what} to put it in a workflow")


def _clean_step(s: dict, actor: dict, n: int) -> dict:
    t = s.get("type")
    if t not in STEP_TYPES:
        raise UserError(f"Step {n}: unknown step type")
    on_error = "continue" if s.get("on_error") == "continue" else "stop"
    label = str(s.get("label", ""))[:80]
    if t == "action":
        spec = actions.ACTIONS.get(s.get("action"))
        if not spec:
            raise UserError(f"Step {n}: unknown action")
        _need(actor, "devices.admin_actions" if spec["role"] == "admin" else "devices.actions", n, "run this action")
        params = {k: str(v)[:200] for k, v in (s.get("params") or {}).items()}
        for p in spec["params"]:
            if p.get("required") and not params.get(p["name"]):
                raise UserError(f"Step {n}: fill in {p['name']}")
        return {"type": t, "label": label, "action": s["action"], "params": params, "targets": _targets(s.get("targets"), n), "on_error": on_error}
    if t == "scan":
        _need(actor, "devices.scan", n, "scan devices")
        mode = s.get("mode") if s.get("mode") in ("inventory", "vulns", "full") else "inventory"
        return {"type": t, "label": label, "mode": mode, "targets": _targets(s.get("targets"), n), "on_error": on_error}
    if t == "ticket":
        _need(actor, "helpdesk.manage", n, "open tickets")
        title = str(s.get("title", "")).strip()[:200]
        if not title:
            raise UserError(f"Step {n}: the ticket needs a title")
        pr = s.get("priority") if s.get("priority") in ("low", "normal", "high", "urgent") else "normal"
        return {"type": t, "label": label, "title": title, "body": str(s.get("body", ""))[:4000], "priority": pr, "on_error": on_error}
    if t == "notify":
        msg = str(s.get("message", "")).strip()[:500]
        if not msg:
            raise UserError(f"Step {n}: write the message")
        return {"type": t, "label": label, "message": msg, "on_error": "continue"}
    if t == "wait":
        m = int(s.get("minutes") or 0)
        if not (1 <= m <= 1440):
            raise UserError(f"Step {n}: wait 1 to 1440 minutes")
        return {"type": t, "label": label, "minutes": m, "on_error": "stop"}
    h = int(s.get("timeout_hours") or 24)
    return {"type": "approval", "label": label, "message": str(s.get("message", "Please approve this step"))[:300], "timeout_hours": max(1, min(h, 720)),
            "different_person": bool(s.get("different_person")), "on_error": "stop"}


# ------------------------------------------------------------------ running
def _fill(text: str, ctx: dict) -> str:
    """Replace {{name}} with a value from the event that started the run (device, event, …)."""
    return re.sub(r"\{\{\s*([a-z_]{1,30})\s*\}\}", lambda m: str(ctx.get(m.group(1), ""))[:200], text)


def _resolve(t: dict, ctx: dict) -> list[dict]:
    if t["type"] == "devices":
        ids = t["ids"]
        rows = [db.one("SELECT * FROM devices WHERE id=?", (i,)) for i in ids]
    elif t["type"] == "tag":
        rows = [d for d in db.q("SELECT * FROM devices") if t["tag"].lower() in [x.strip().lower() for x in (d.get("tags") or "").split(",")]]
    elif t["type"] == "os":
        rows = db.q("SELECT * FROM devices WHERE os_family=?", (t["os"],))
    elif t["type"] == "event_device":
        i = ctx.get("device_id")
        rows = [db.one("SELECT * FROM devices WHERE id=?", (i,))] if i else []
    else:
        rows = db.q("SELECT * FROM devices")
    return [r for r in rows if r][:MAX_DEVICES]


def _state(run_id: int) -> list[dict]:
    r = db.one("SELECT steps_state FROM workflow_runs WHERE id=?", (run_id,))
    return _json(r["steps_state"], []) if r else []


def _set(run_id: int, i: int, **fields) -> None:
    """Update one step's live state (status pending|running|waiting|success|failure|skipped|cancelled, times)."""
    with _lock:
        st = _state(run_id)
        if 0 <= i < len(st):
            st[i].update(fields)
            db.update("workflow_runs", run_id, steps_state=json.dumps(st))


def _log(run_id: int, msg: str) -> None:
    line = time.strftime("%H:%M:%S ") + msg
    r = db.one("SELECT log FROM workflow_runs WHERE id=?", (run_id,))
    db.update("workflow_runs", run_id, log=((r["log"] if r else "") + line + "\n")[-30000:])
    i = getattr(_cur, "i", None)
    if i is not None and getattr(_cur, "rid", None) == run_id:
        with _lock:
            st = _state(run_id)
            if 0 <= i < len(st):
                st[i].setdefault("log", []).append(line)
                st[i]["log"] = st[i]["log"][-300:]
                db.update("workflow_runs", run_id, steps_state=json.dumps(st))


def start(wid: int, trigger: str, actor: str, ctx: dict | None = None) -> int:
    w = db.one("SELECT * FROM workflows WHERE id=?", (wid,))
    if not w:
        raise UserError("Workflow not found")
    if db.one("SELECT 1 FROM workflow_runs WHERE workflow_id=? AND status IN ('running','waiting')", (wid,)):
        raise UserError("This workflow is already running; wait for it to finish or cancel it")
    rid = db.insert("workflow_runs", workflow_id=wid, workflow_name=w["name"], status="running", trigger=trigger, started=time.time(),
                    started_by=actor, context=json.dumps(ctx or {}), step_index=0, log="",
                    steps_state=json.dumps([{"i": i, "name": st.get("label") or STEP_TYPES.get(st.get("type"), "Step"), "type": st.get("type"),
                                             "status": "pending", "log": []} for i, st in enumerate(_json(w["steps"], []))]))
    db.update("workflows", wid, last_run=time.time())
    hooks.emit("workflow.started", {"workflow": w["name"], "run_id": rid, "trigger": trigger})
    _pool.submit(advance, rid)
    return rid


def _finish(rid: int, status: str, why: str = "") -> None:
    with _lock:
        st = _state(rid)
        now = time.time()
        for x in st:
            if x["status"] in ("running", "waiting"):
                x.update(status="failure" if status in ("failed", "rejected") else "cancelled", finished=now)
            elif x["status"] == "pending" and status != "done":
                x["status"] = "skipped"
        db.update("workflow_runs", rid, steps_state=json.dumps(st))
    db.update("workflow_runs", rid, status=status, finished=time.time(), resume_at=None, waiting_for="")
    if why:
        _log(rid, why)
    r = db.one("SELECT workflow_name FROM workflow_runs WHERE id=?", (rid,))
    hooks.emit("workflow.finished" if status == "done" else "workflow.failed", {"workflow": r["workflow_name"] if r else "", "run_id": rid, "status": status})


def advance(rid: int) -> None:
    """Run steps from where the run stands until it finishes, waits or fails. Safe to call twice; only one thread advances a run."""
    with _lock:
        run = db.one("SELECT * FROM workflow_runs WHERE id=?", (rid,))
        if not run or run["status"] != "running" or run.get("busy"):
            return
        db.update("workflow_runs", rid, busy=1)
    try:
        w = db.one("SELECT * FROM workflows WHERE id=?", (run["workflow_id"],))
        steps = _json(w["steps"], []) if w else []
        ctx = _json(run["context"], {})
        i = run["step_index"]
        while i < len(steps):
            cur = db.one("SELECT status FROM workflow_runs WHERE id=?", (rid,))
            if not cur or cur["status"] != "running":
                return
            s = steps[i]
            name = s.get("label") or STEP_TYPES[s["type"]]
            _cur.i, _cur.rid = i, rid
            _set(rid, i, status="running", started=time.time(), finished=None)
            if s["type"] == "approval":
                _set(rid, i, status="waiting")
                db.update("workflow_runs", rid, status="waiting", waiting_for=_fill(s["message"], ctx), step_index=i,
                          resume_at=time.time() + s["timeout_hours"] * 3600)
                _log(rid, f"Step {i + 1} ({name}): waiting for approval")
                hooks.emit("workflow.approval", {"workflow": run["workflow_name"], "run_id": rid, "message": _fill(s["message"], ctx)})
                return
            if s["type"] == "wait":
                _set(rid, i, status="waiting")
                db.update("workflow_runs", rid, status="waiting", waiting_for=f"Waiting {s['minutes']} minutes", step_index=i + 1,
                          resume_at=time.time() + s["minutes"] * 60, resume_kind="timer")
                _log(rid, f"Step {i + 1} ({name}): waiting {s['minutes']} minutes")
                return
            ok = True
            try:
                ok = _do(rid, i, s, ctx)
            except Exception as e:  # noqa: BLE001 - a failing step is recorded, never lost
                _log(rid, f"Step {i + 1} ({name}) failed: {str(e)[:300]}")
                ok = False
            _set(rid, i, status="success" if ok else "failure", finished=time.time())
            i += 1
            db.update("workflow_runs", rid, step_index=i)
            if not ok and s.get("on_error") != "continue":
                return _finish(rid, "failed", f"Stopped at step {i}.")
        _finish(rid, "done", "Finished.")
    finally:
        _cur.i = _cur.rid = None
        db.update("workflow_runs", rid, busy=0)


def _do(rid: int, i: int, s: dict, ctx: dict) -> bool:
    name = s.get("label") or STEP_TYPES[s["type"]]
    if s["type"] == "notify":
        hooks.emit("workflow.notify", {"message": _fill(s["message"], ctx), "run_id": rid})
        _log(rid, f"Step {i + 1} ({name}): notification sent")
        return True
    if s["type"] == "ticket":
        tid = db.insert("tickets", title=_fill(s["title"], ctx), body=_fill(s.get("body", ""), ctx), priority=s["priority"], category="workflow",
                        requester="workflow", assignee="", device_id=ctx.get("device_id"), status="open", created=time.time(), updated=time.time())
        hooks.emit("ticket.created", {"id": tid, "title": s["title"], "via_workflow": True})
        _log(rid, f"Step {i + 1} ({name}): ticket #{tid} opened")
        return True
    devs = _resolve(s["targets"], ctx)
    if not devs:
        _log(rid, f"Step {i + 1} ({name}): no matching devices")
        return True
    good = 0
    for d in devs:
        try:
            if s["type"] == "action":
                params = {k: _fill(v, ctx) for k, v in s["params"].items()}
                r = actions.execute(d, s["action"], params)
                if r.rc == 0:
                    good += 1
                else:
                    _log(rid, f"  {d['name']}: exit code {r.rc} {((r.err or r.out or '').strip()[-160:])}")
            else:
                fn = {"inventory": ops.inventory, "vulns": ops.vuln_scan, "full": ops.full_scan}[s["mode"]]
                fn(d["id"], lambda m: None)
                good += 1
        except Exception as e:  # noqa: BLE001
            _log(rid, f"  {d['name']}: {str(e)[:200]}")
    _log(rid, f"Step {i + 1} ({name}): {good} of {len(devs)} devices succeeded")
    return good == len(devs)


def answer(rid: int, approve: bool, who: str, note: str = "") -> None:
    run = db.one("SELECT * FROM workflow_runs WHERE id=?", (rid,))
    if not run or run["status"] != "waiting" or run.get("resume_kind") == "timer":
        raise UserError("This run is not waiting for an answer")
    w = db.one("SELECT steps FROM workflows WHERE id=?", (run["workflow_id"],))
    step = (_json(w["steps"], []) or [{}])[run["step_index"]] if w else {}
    if approve and step.get("different_person") and who == run["started_by"]:
        raise UserError("This step needs someone other than the person who started the run")
    if approve:
        _cur.i, _cur.rid = run["step_index"], rid
        try:
            _log(rid, f"Approved by {who}" + (f": {note[:200]}" if note else ""))
        finally:
            _cur.i = _cur.rid = None
        _set(rid, run["step_index"], status="success", finished=time.time())
        db.update("workflow_runs", rid, status="running", step_index=run["step_index"] + 1, waiting_for="", resume_at=None)
        _pool.submit(advance, rid)
    else:
        _cur.i, _cur.rid = run["step_index"], rid
        try:
            _log(rid, f"Rejected by {who}" + (f": {note[:200]}" if note else ""))
        finally:
            _cur.i = _cur.rid = None
        _finish(rid, "rejected")


def cancel(rid: int, who: str) -> None:
    run = db.one("SELECT status FROM workflow_runs WHERE id=?", (rid,))
    if not run or run["status"] not in ("running", "waiting"):
        raise UserError("This run has already ended")
    _finish(rid, "cancelled", f"Cancelled by {who}")


# ------------------------------------------------------------------ triggers
def on_event(event: str, payload: dict) -> None:
    if event.startswith(NO_TRIGGER):
        return
    for w in db.q("SELECT * FROM workflows WHERE enabled=1 AND trigger='event' AND event=?", (event,)):
        if time.time() - (w["last_run"] or 0) < EVENT_COOLDOWN:
            continue
        ctx = {k: v for k, v in payload.items() if isinstance(v, (str, int, float))}
        ctx["event"] = event
        try:
            start(w["id"], "event:" + event, "event", ctx)
        except UserError:
            pass  # already running


def schedule_due(w: dict, now: float) -> bool:
    """Is a scheduled workflow due? Weekdays (Monday = 0) limit it to chosen days; a time of day makes it run once on each of them."""
    lt = time.localtime(now)
    days = [int(d) for d in (w.get("schedule_days") or "").split(",") if d != ""]
    if days and lt.tm_wday not in days:
        return False
    at = w.get("schedule_time") or ""
    last = w.get("last_run") or 0
    if at:
        hh, mm = int(at[:2]), int(at[3:])
        if (lt.tm_hour, lt.tm_min) < (hh, mm):
            return False
        midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
        return last < midnight + hh * 3600 + mm * 60  # not yet run since today's start time
    return now - last >= (w.get("schedule_minutes") or 60) * 60


def tick() -> None:
    """Called by the scheduler every 30 seconds: scheduled starts, timers that ran out, approvals that timed out."""
    now = time.time()
    for w in db.q("SELECT * FROM workflows WHERE enabled=1 AND trigger='schedule'"):
        if schedule_due(w, now):
            try:
                start(w["id"], "schedule", "schedule", {})
            except UserError:
                db.update("workflows", w["id"], last_run=now)
    for r in db.q("SELECT * FROM workflow_runs WHERE status='waiting' AND resume_at IS NOT NULL AND resume_at<=?", (now,)):
        if r.get("resume_kind") == "timer":
            _set(r["id"], r["step_index"] - 1, status="success", finished=time.time())
            db.update("workflow_runs", r["id"], status="running", waiting_for="", resume_at=None, resume_kind=None)
            _pool.submit(advance, r["id"])
        else:
            _finish(r["id"], "failed", "Nobody answered the approval in time.")
    # a run left "busy" by a restart is picked up again
    for r in db.q("SELECT id FROM workflow_runs WHERE status='running' AND busy=0 AND started<?", (now - 120,)):
        _pool.submit(advance, r["id"])


def init() -> None:
    db.run("UPDATE workflow_runs SET busy=0")  # nothing is running right after a start
    hooks.subscribe("workflows", "*", on_event)


def clear_runs(workflow_id: int = 0) -> int:
    """Delete finished runs (never running or waiting ones), for one workflow or all. Returns how many were removed."""
    sql = "FROM workflow_runs WHERE status NOT IN ('running','waiting')" + (" AND workflow_id=?" if workflow_id else "")
    args = (workflow_id,) if workflow_id else ()
    n = db.one("SELECT COUNT(*) AS n " + sql, args)["n"]
    db.run("DELETE " + sql, args)
    return n


def delete_run(rid: int) -> None:
    r = db.one("SELECT status FROM workflow_runs WHERE id=?", (rid,))
    if not r:
        raise UserError("Run not found")
    if r["status"] in ("running", "waiting"):
        raise UserError("Cancel the run before deleting it")
    db.run("DELETE FROM workflow_runs WHERE id=?", (rid,))
