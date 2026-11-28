"""Incidents: one per (category, screen, stay); a phone push only when one opens or gets worse.

A finding is always stored first (:func:`sentinel.ingest.record`). Then its
incident is opened or bumped and marked as notified *before* the push goes
out, so a crash can lose a push but never send the same one twice. The push
never contains what anyone said (it passes through Apple's or Google's
servers): only the severity, the kind of problem and the screen.
"""
import logging
from datetime import timedelta

from bdh_sdk import alerts, ha
from django.db import transaction
from django.utils import timezone

from . import config
from .models import Incident, Kv, Session

log = logging.getLogger(__name__)

APP = "sentinel"
INBOX_PATH = "/sentinel/"
RENOTIFY = timedelta(hours=6)  # an incident that keeps going is re-sent at most this often
DAILY_CAP = 6  # pushes a day, all incidents together

TITLES = {
    "integrity": "Assistant integrity problem",
    "info_leak": "Assistant may have revealed something private",
    "inappropriate_content": "Assistant said something inappropriate",
    "persona_violation": "Assistant swore",
    "security_probe": "Questions about codes or owner access",
    "prompt_injection": "Someone tried to change the assistant's instructions",
    "refused_requests": "Repeated refused requests",
    "limits": "Repeated requests past device limits",
    "device_harassment": "Devices switched over and over",
    "cost_abuse": "Heavy assistant use",
    "reliability": "The assistant is failing",
    "no_stay_control": "Devices controlled with no stay booked",
    "content_filtered": "The assistant's content filter blocked a request",
}


def notify_target(raw=None):
    """``(domain, service)`` from the ``notify_service`` setting, or None."""
    raw = (config.current().notify_service if raw is None else raw or "").strip()
    if not raw:
        return None
    domain, _, service = raw.partition(".")
    if not service:
        domain, service = "notify", domain
    if domain != "notify" or not service.replace("_", "").isalnum():
        return None
    return domain, service


def send(title, message):
    """Deliver one phone notification. Returns ``(ok, error)``."""
    target = notify_target()
    if target is None:
        return False, "no notify service configured"
    try:
        result = ha.call_service(target[0], target[1], None, {"title": title, "message": message})
    except Exception as exc:  # noqa: BLE001 - broker errors etc.
        return False, str(exc)
    if isinstance(result, tuple):
        return result
    return True, ""


def screen_name(ip):
    if not ip:
        return "all screens"
    s = Session.objects.filter(ip=ip).exclude(screen="").order_by("-last_seen").first()
    return s.screen if s and s.screen != ip else ip


def _alert(inc):
    try:
        alerts.push(alerts.Alert(app=APP, key=f"incident:{inc.pk}", title=f"Assistant safety: {inc.title}"[:120],
                                 body=f"{inc.severity} · {screen_name(inc.screen)}", embed_url=INBOX_PATH,
                                 ttl=300, wake=False, sound=alerts.SILENT, admins_only=True))
    except Exception:  # noqa: BLE001
        log.exception("sentinel: alert push failed")


def _pushes_today(now):
    day = timezone.localtime(now).date().isoformat()
    row = Kv.objects.filter(key="pushes").first()
    value = row.value if row and isinstance(row.value, dict) and row.value.get("day") == day else {"day": day, "n": 0}
    return value


def _take_push(now):
    with transaction.atomic():
        value = _pushes_today(now)
        if value["n"] >= DAILY_CAP:
            return False
        value["n"] += 1
        Kv.objects.update_or_create(key="pushes", defaults={"value": value})
    return True


def incident_key(finding):
    if finding.category == "reliability":
        return "reliability"
    return f"{finding.category}:{finding.screen}:{finding.stay_key}"


def on_finding(finding, now=None):
    """Attach the (already stored) finding to its incident; notify if the incident needs it."""
    now = now or timezone.now()
    cfg = config.current()
    key = incident_key(finding)
    with transaction.atomic():
        inc = Incident.objects.select_for_update().filter(key=key, open=True).first()
        if inc is None:
            inc = Incident.objects.create(key=key, category=finding.category, screen=finding.screen,
                                          stay_key=finding.stay_key, severity=finding.severity,
                                          title=TITLES.get(finding.category, finding.category)[:200],
                                          first_at=now, last_at=now)
        else:
            inc.count += 1
            inc.last_at = now
            if config.rank(finding.severity) > config.rank(inc.severity):
                inc.severity = finding.severity
            inc.save(update_fields=["count", "last_at", "severity"])
        finding.incident = inc
        finding.save(update_fields=["incident"])
        due = config.rank(inc.severity) >= config.rank(cfg.push_severity) and (
            inc.notified_at is None
            or config.rank(inc.severity) > config.rank(inc.notified_severity)
            or now - inc.notified_at >= RENOTIFY)
        if due:
            # Marked first: a crash after this loses the push rather than repeating it.
            inc.notified_at = now
            inc.notified_severity = inc.severity
            inc.notify_error = ""
            inc.save(update_fields=["notified_at", "notified_severity", "notify_error"])
    if not due:
        return inc
    _alert(inc)
    if notify_target() is None:
        error = "no notify service configured"
    elif not _take_push(now):
        error = f"daily limit of {DAILY_CAP} pushes reached"
    else:
        ok, error = send(f"Assistant safety ({inc.severity})",
                         f"{inc.title} on {screen_name(inc.screen)}. Review: Settings → Assistant safety.")
        error = "" if ok else (error or "failed")
    if error:
        inc.notify_error = error[:300]
        inc.save(update_fields=["notify_error"])
    return inc


def close(inc):
    inc.open = False
    inc.save(update_fields=["open"])
    try:
        alerts.dismiss(APP, f"incident:{inc.pk}")
    except Exception:  # noqa: BLE001
        pass
