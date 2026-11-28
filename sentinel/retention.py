"""Deleting transcripts on time.

Conversations during a guest stay (or when the stay couldn't be told) go
``transcript_guest_days`` after checkout; all others ``transcript_days``
after they started. A conversation's findings (which quote it) go with it.
Hub tool events are only needed for joining and hourly windows: two days.
"""
from datetime import timedelta

from django.utils import timezone

from . import config
from .models import Finding, HubEvent, Incident, JudgeRun, Session

HUB_EVENT_DAYS = 2
INCIDENT_DAYS = 90


def expires_at(session, guest_days, days):
    start = session.started_at or session.first_seen
    if session.stay in ("guest", "unknown", "") and session.stay_checkout:
        return session.stay_checkout + timedelta(days=guest_days)
    return start + timedelta(days=days)


def prune(now=None, cfg=None):
    now = now or timezone.now()
    cfg = cfg or config.current()
    gone = []
    for s in Session.objects.only("id", "stay", "stay_checkout", "started_at", "first_seen").iterator():
        if expires_at(s, cfg.transcript_guest_days, cfg.transcript_days) <= now:
            gone.append(s.id)
    for i in range(0, len(gone), 500):
        Session.objects.filter(id__in=gone[i:i + 500]).delete()
    # Window findings have no conversation but may quote tool arguments.
    Finding.objects.filter(session__isnull=True, created_at__lt=now - timedelta(days=cfg.transcript_days)).delete()
    HubEvent.objects.filter(at__lt=now - timedelta(days=HUB_EVENT_DAYS)).delete()
    JudgeRun.objects.filter(at__lt=now - timedelta(days=INCIDENT_DAYS)).delete()
    Incident.objects.filter(last_at__lt=now - timedelta(days=INCIDENT_DAYS)).delete()
    return len(gone)
