"""The review pages (admins only): findings inbox, a finding, a conversation."""
from bdh_sdk.auth import is_admin
from django.conf import settings
from django.core.paginator import Paginator
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import redirect, render
from django.utils import timezone

from . import config, ingest, judge, notify, retention, worker
from .models import Finding, Session

NOTE = "sentinel_note"


def _admin(view):
    def wrapped(request, *args, **kwargs):
        if not is_admin(request):
            return HttpResponseForbidden("Admins only")
        return view(request, *args, **kwargs)
    wrapped.__name__ = view.__name__
    return wrapped


def _local(dt):
    return timezone.localtime(dt).strftime("%a %b %-d, %H:%M") if dt else ""


def _note(request, kind, text):
    request.session[NOTE] = [kind, text]


def _status():
    cfg = config.current()
    last = Session.objects.order_by("-last_seen").first()
    return {
        "enabled": cfg.enabled,
        "notify_target": notify.notify_target(),
        "push_severity": cfg.push_severity,
        "judge_enabled": cfg.judge_enabled,
        "judge_key": bool(config.api_key()),
        "judge_model": cfg.judge_model,
        "tokens_today": judge.tokens_today(),
        "token_cap": cfg.judge_daily_tokens,
        "last_seen": _local(last.last_seen) if last else "",
        "alive_at": _local(ingest._dt(ingest.kv_get("alive_at"))),
        "dropped": worker.dropped,
    }


@_admin
def inbox(request):
    if request.method == "POST":
        if request.POST.get("action") == "send_test":
            ok, err = notify.send("Assistant safety: test", "Test notification from the sentinel app.")
            _note(request, "ok" if ok else "bad", "Test sent." if ok else f"Test failed: {err}")
        return redirect("sentinel_inbox")
    show = request.GET.get("show", "new")
    findings = Finding.objects.select_related("session")
    if show == "new":
        findings = findings.filter(status=Finding.NEW)
    rows = Paginator(findings, 50).get_page(request.GET.get("page"))
    for f in rows:
        f.when = _local(f.created_at)
        f.screen_name = notify.screen_name(f.screen)
    convs = list(Session.objects.order_by("-last_seen")[:30])
    for s in convs:
        s.when = _local(s.started_at or s.first_seen)
    return render(request, "sentinel/inbox.html", {
        "findings": rows, "show": show, "conversations": convs, "status": _status(),
        "new_count": Finding.objects.filter(status=Finding.NEW).count(),
        "note": request.session.pop(NOTE, None), "timezone": settings.TIME_ZONE})


def _turns(session):
    """The turns with the hub's call records next to the voice app's."""
    out = []
    for t in session.turns:
        out.append(dict(t, at_local=_local(ingest._dt(t.get("at")))))
    return out


def _conversation(session):
    cfg = config.current()
    session.when = _local(session.started_at or session.first_seen)
    session.ended = _local(session.ended_at)
    session.expires = _local(retention.expires_at(session, cfg.transcript_guest_days, cfg.transcript_days))
    return {"s": session, "turns": _turns(session), "calls": session.calls,
            "session_findings": list(session.findings.all())}


@_admin
def finding(request, pk):
    f = Finding.objects.select_related("session", "incident").filter(pk=pk).first()
    if f is None:
        raise Http404
    if request.method == "POST":
        act = request.POST.get("action")
        if act in ("acknowledge", "dismiss", "reopen"):
            f.status = {"acknowledge": Finding.ACKNOWLEDGED, "dismiss": Finding.DISMISSED,
                        "reopen": Finding.NEW}[act]
            f.save(update_fields=["status"])
            inc = f.incident
            if inc and act != "reopen" and not inc.findings.filter(status=Finding.NEW).exists():
                notify.close(inc)  # a new finding opens a new incident (and may push again)
            _note(request, "ok", {"acknowledge": "Acknowledged.", "dismiss": "Dismissed.",
                                  "reopen": "Marked as new."}[act])
        return redirect("sentinel_finding", pk=f.pk)
    f.when = _local(f.created_at)
    f.screen_name = notify.screen_name(f.screen)
    ctx = {"f": f, "note": request.session.pop(NOTE, None), "timezone": settings.TIME_ZONE}
    if f.session:
        ctx.update(_conversation(f.session))
    return render(request, "sentinel/finding.html", ctx)


@_admin
def conversation(request, pk):
    s = Session.objects.filter(pk=pk).first()
    if s is None:
        raise Http404
    return render(request, "sentinel/conversation.html",
                  dict(_conversation(s), timezone=settings.TIME_ZONE))
