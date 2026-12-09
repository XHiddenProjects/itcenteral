"""Opens helpdesk tickets for operational alerts. One open ticket per distinct alert title."""
import time

from app import db

PRIORITY = {"cert.expiring": "high", "backup.failed": "high", "finding.critical": "urgent", "task.failed": "normal"}


def _title(event, d):
    if event == "cert.expiring":
        left = d.get("days_left")
        return f"Certificate on {d.get('name', 'a device')} " + ("has expired" if left is not None and left < 0 else f"expires in {left} days")
    if event == "backup.failed":
        return "Server backup failed"
    if event == "finding.critical":
        return f"Critical finding on {d.get('name', 'a device')}: {d.get('title') or d.get('cve') or 'see vulnerabilities'}"[:150]
    return f"Background task failed: {d.get('kind', '')} {d.get('target', '')}".strip()[:150]


def register(api):
    def on_event(event, d):
        title = _title(event, d)
        if db.one("SELECT 1 FROM tickets WHERE title=? AND status NOT IN ('closed','resolved')", (title,)):
            return
        now = time.time()
        db.insert("tickets", title=title, body=f"Opened automatically by the 'Alerts to helpdesk tickets' plugin.\n\nEvent: {event}\n{d}",
                  priority=PRIORITY.get(event, "normal"), category="alert", requester="ITCenteral", device_id=d.get("device_id"), created=now, updated=now)
        api.logger.info("ticket opened for %s", event)
    for ev in PRIORITY:
        api.on(ev, on_event)
