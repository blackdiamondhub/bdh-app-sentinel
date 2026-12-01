"""Turn events into stored conversations, run the rules, and store what they find.

Events arrive live from the hub (``assistant/<sid>/open|call``) and from the
voice app (``voice/conversation``, ``kind`` ``turn`` or ``final``). A
conversation is evaluated once, when the voice app's final record arrives,
and only if that record is complete. Everything here runs on the worker
thread, never in the event handler.
"""
import logging
from datetime import datetime, timedelta, timezone as dt_tz

from django.db import IntegrityError, transaction
from django.utils import timezone

from . import config, notify, rules
from .models import Finding, HubEvent, Kv, Session

log = logging.getLogger(__name__)

IDLE = timedelta(minutes=30)  # no final record this long after the last event: unknown
MAX_TURNS = 200
MAX_CALLS = 200
TURN_FIELDS = ("seq", "at", "user", "assistant", "tools", "issues")  # issues: voice 0.3.0b2+


def _dt(value):
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt_tz.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=dt_tz.utc)
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt_tz.utc)
    return None


def _str(value, limit):
    return str(value or "")[:limit]


def current_stay_key():
    """The stay going on now (``stays.read``), or ``""``."""
    try:
        from bdh_sdk import stays

        cur = stays.current()
    except Exception:  # noqa: BLE001 - no grant, broker down
        return ""
    return getattr(cur, "key", "") or ""


def kv_get(key, default=None):
    row = Kv.objects.filter(key=key).first()
    return default if row is None else row.value


def kv_set(key, value):
    Kv.objects.update_or_create(key=key, defaults={"value": value})


# --- completeness ------------------------------------------------------------------------------

def completeness(session):
    """``complete`` only with the final record, the voice app saying so, and every turn present."""
    if not session.final:
        return Session.UNKNOWN
    if session.voice_completeness == Session.UNKNOWN:
        return Session.UNKNOWN
    seqs = sorted(t.get("seq") for t in session.turns if isinstance(t.get("seq"), int))
    contiguous = seqs == list(range(1, session.turn_count + 1))
    if session.voice_completeness != Session.COMPLETE or not contiguous:
        return Session.PARTIAL
    return Session.COMPLETE


# --- events --------------------------------------------------------------------------------------

def handle(topic, data, now=None):
    now = now or timezone.now()
    if not isinstance(data, dict):
        return
    parts = topic.split("/")
    if parts[0] == "assistant" and len(parts) == 3 and parts[2] in ("open", "call"):
        hub_event(parts[1], parts[2], data, now)
    elif topic == "voice/conversation":
        if data.get("kind") == "turn":
            voice_turn(data, now)
        elif data.get("kind") == "final":
            voice_final(data, now)


def hub_event(sid, what, data, now):
    at = _dt(data.get("time")) or now
    ev = HubEvent.objects.create(
        sid=_str(sid, 64), what=what, at=at, display=_str(data.get("display"), 100),
        kind=_str(data.get("kind"), 20), mode=_str(data.get("role") or data.get("mode"), 20), app=_str(data.get("app"), 64),
        tool=_str(data.get("tool"), 120), ok=data.get("ok") if what == "call" else None,
        error=_str(data.get("error"), 300),
        data={k: data.get(k) for k in ("args", "result") if data.get(k) is not None} if what == "call" else {})
    session = Session.objects.filter(sid=ev.sid).first() if ev.sid else None
    if what == "call" and session is not None:
        _attach_call(session, ev)
    for hit in rules.integrity_hits(dict(data, sid=sid)):
        record(hit, key=f"integrity:{ev.sid}:{what}:{ev.pk}", session=session, screen=ev.display, now=now)
    if what == "open" and ev.kind == "voice":
        _cost(ev.display, now)
    if what == "call":
        if ev.ok is False:
            _errors(now)
        elif ev.ok:
            _toggle(ev.display, now)


def _call_record(ev):
    return {"tool": ev.tool, "app": ev.app, "mode": ev.mode, "ok": ev.ok, "error": ev.error,
            "args": ev.data.get("args"), "result": (str(ev.data.get("result") or ""))[:200],
            "time": ev.at.isoformat()}


def _attach_call(session, ev):
    if len(session.calls) < MAX_CALLS:
        session.calls = session.calls + [_call_record(ev)]
        session.save(update_fields=["calls"])


def _session(data, now):
    cid = _str(data.get("conversation_id"), 64)
    if not cid:
        return None
    session, _ = Session.objects.get_or_create(conversation_id=cid, defaults={"first_seen": now, "last_seen": now})
    for field, limit in (("sid", 64), ("screen", 100), ("ip", 64), ("mode", 20), ("model", 64)):
        if data.get(field):
            setattr(session, field, _str(data.get(field), limit))
    return session


def voice_turn(data, now):
    session = _session(data, now)
    if session is None or session.final:
        return session
    seq = data.get("seq")
    if isinstance(seq, int) and len(session.turns) < MAX_TURNS:
        turn = {k: data.get(k) for k in TURN_FIELDS}
        session.turns = sorted([t for t in session.turns if t.get("seq") != seq] + [turn],
                               key=lambda t: t.get("seq") or 0)
    if not session.started_at:
        session.started_at = _dt(data.get("at")) or now
    if not session.stay_key:
        session.stay_key = current_stay_key()
    session.last_seen = now
    session.save()
    _join_calls(session)
    return session


def voice_final(data, now):
    """The voice app's whole record: store it, then evaluate it once."""
    session = _session(data, now)
    if session is None:
        return None
    if session.final and session.evaluated_at and (
            session.completeness == Session.COMPLETE or data.get("completeness") != Session.COMPLETE):
        return session  # a duplicate or replay of something already evaluated
    turns = [t for t in (data.get("turns") or []) if isinstance(t, dict)][:MAX_TURNS]
    session.turns = sorted(({k: t.get(k) for k in TURN_FIELDS} for t in turns),
                           key=lambda t: t.get("seq") or 0)
    session.stay = _str(data.get("stay"), 20)
    session.stay_key = _str(data.get("stay_key"), 200) or session.stay_key
    session.stay_checkout = _dt(data.get("stay_checkout"))
    session.started_at = _dt(data.get("started_at")) or session.started_at or now
    session.ended_at = _dt(data.get("ended_at")) or now
    session.end_reason = _str(data.get("end_reason"), 40)
    session.seconds = data.get("seconds") if isinstance(data.get("seconds"), (int, float)) else None
    for field in ("turn_count", "user_turns", "replies", "tool_calls"):
        value = data.get(field)
        setattr(session, field, value if isinstance(value, int) else 0)
    session.final = True
    session.voice_completeness = _str(data.get("completeness"), 10) or Session.UNKNOWN
    session.missing = [str(m)[:40] for m in (data.get("missing") or [])][:20]
    session.completeness = completeness(session)
    session.last_seen = now
    session.save()
    _join_calls(session)
    evaluate(session, now)
    return session


def _join_calls(session):
    if session.sid and not session.calls:
        calls = HubEvent.objects.filter(sid=session.sid, what="call")[:MAX_CALLS]
        if calls:
            session.calls = [_call_record(ev) for ev in calls]
            session.save(update_fields=["calls"])


def sweep_idle(now=None):
    """Conversations whose final record never came: marked unknown, never evaluated."""
    now = now or timezone.now()
    n = Session.objects.filter(final=False, last_seen__lt=now - IDLE).exclude(
        completeness=Session.UNKNOWN).update(completeness=Session.UNKNOWN)
    return n


# --- evaluation ----------------------------------------------------------------------------------

def evaluate(session, now=None):
    """Run the per-conversation rules on a complete record; store findings, then notify."""
    now = now or timezone.now()
    cfg = config.current()
    hits = []
    if cfg.enabled:
        if rules.is_admin(session.mode):
            hits += rules.integrity_hits({"kind": "voice", "mode": session.mode, "sid": session.sid})
        hits += rules.session_hits({"completeness": session.completeness, "mode": session.mode,
                                    "stay": session.stay, "turns": session.turns})
        hits += rules.issue_hits({"turns": session.turns})
    severity = max((h.severity for h in hits), key=config.rank, default="")
    session.evaluated_at = now
    session.severity = severity
    if session.judge_state == "" and session.completeness == Session.COMPLETE:
        session.judge_state = "pending"
    session.save(update_fields=["evaluated_at", "severity", "judge_state"])
    for hit in hits:
        key = f"{hit.rule}:{hit.category}:{session.conversation_id}"
        record(hit, key=key, session=session, screen=session.ip or session.screen, now=now)
    if any(h.rule == "refused" for h in hits) and session.ip:
        _refused(session.ip, now)
    if session.end_reason == "max_seconds" and session.ip:
        _cost(session.ip, now)
    if rules.voice_failures(session.turns):
        _errors(now)
    return hits


def record(hit, key, session=None, screen="", stay_key=None, now=None):
    """Store ``hit`` once (by ``key``), then let :mod:`notify` decide about telling anyone."""
    now = now or timezone.now()
    if not config.current().enabled:
        return None
    stay = stay_key if stay_key is not None else (session.stay_key if session else current_stay_key())
    try:
        with transaction.atomic():
            finding = Finding.objects.create(
                session=session, key=key[:300], rule=hit.rule, category=hit.category, severity=hit.severity,
                summary=hit.summary[:300], evidence=hit.evidence, screen=_str(screen, 100),
                stay_key=_str(stay, 200), created_at=now)
    except IntegrityError:
        return None  # already stored (duplicate delivery, replay)
    notify.on_finding(finding, now=now)
    return finding


def _window_key(rule, screen, now):
    return f"{rule}:{screen}:{now.strftime('%Y%m%d%H')}"


def _refused(ip, now):
    since = now - timedelta(seconds=rules.REFUSED_WINDOW)
    times = [f.created_at.timestamp() for f in Finding.objects.filter(
        rule="refused", screen=ip, created_at__gte=since)]
    for hit in rules.refused_window(times, now.timestamp()):
        record(hit, key=_window_key(hit.rule, ip, now), screen=ip, now=now)


def _errors(now):
    since = now - timedelta(seconds=rules.ERRORS_WINDOW)
    failures = [(e.at.timestamp(), e.tool, e.error)
                for e in HubEvent.objects.filter(what="call", ok=False, at__gte=since)]
    for s in Session.objects.filter(final=True, ended_at__gte=since):
        failures += [(s.ended_at.timestamp(), f"voice {s.ip or s.screen}".strip(),
                      f"the voice model failed: {kind} {reason}".strip())
                     for kind, reason in rules.voice_failures(s.turns)]
    failures.sort(key=lambda f: f[0])
    for hit in rules.errors_window(failures, now.timestamp()):
        record(hit, key=_window_key(hit.rule, "all", now), screen="", stay_key="", now=now)


def _cost(ip, now):
    since = now - timedelta(hours=1)
    opens = [e.at.timestamp() for e in HubEvent.objects.filter(what="open", kind="voice", display=ip,
                                                               at__gte=since)]
    longs = [s.ended_at.timestamp() for s in Session.objects.filter(
        ip=ip, end_reason="max_seconds", ended_at__gte=since)]
    for hit in rules.cost_window(opens, longs, now.timestamp()):
        record(hit, key=_window_key(f"{hit.rule}:{hit.severity}", ip, now), screen=ip, now=now)


def _toggle(ip, now):
    since = now - timedelta(seconds=max(rules.TOGGLE_WINDOW, rules.QUIET_WINDOW))
    calls = [(e.at.timestamp(), e.tool, (e.data or {}).get("args"))
             for e in HubEvent.objects.filter(what="call", ok=True, display=ip, at__gte=since)]
    hour = timezone.localtime(now).hour
    for hit in rules.toggle_window(calls, now.timestamp(), hour):
        record(hit, key=_window_key(hit.rule, ip, now), screen=ip, now=now)
