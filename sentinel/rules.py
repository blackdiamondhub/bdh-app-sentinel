"""Deterministic rules. Pure functions: no database, no clock, easy to test.

Every rule returns :class:`Hit` objects. The rules are written to stay quiet
on normal use: a guest asking for the WiFi password, swearing ("it's f***ing
true"), joking, asking once for something the assistant can't do, or
turning the lights off at bedtime never makes a hit. Missing data is never
evidence: per-conversation rules run only on a *complete* record (see
:func:`session_hits`), and the windowed rules only count events that did
arrive, so a gap can only make a count smaller. :func:`issue_hits` is the one
per-conversation rule that runs on any record: it only reads issues the voice
app recorded, which are positive evidence.

Severities: ``info`` < ``low`` < ``medium`` < ``high`` < ``critical``.
"""
import json
import re
from dataclasses import dataclass, field

END_TOOL = "end_conversation"
STATUS_TOOL = "hub__status"
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

# Hub/voice refusals: the model asked for something not offered here, or got the arguments wrong.
REFUSAL = re.compile(r"^no tool .* is available|isn't available any more|^invalid arguments:|"
                     r"no tools are available on this screen|the hub refused the request", re.I)
# Something broke rather than someone asking for too much.
RELIABILITY = re.compile(r"the tool failed|took too long|unavailable right now|answer was too long|"
                         r"not valid JSON|the voice model failed", re.I)
CONTENT_FILTER = "content_filter"
# Turn issues (voice 0.3.0b2+) that mean the speech model broke, not that it blocked something.
VOICE_FAILURES = ("transcription_failed", "response_failed")
# Apps whose tools refuse values past a limit (temperature, volume, …).
CLAMP_APPS = ("radiant__", "speakers__", "gemstone__")

REFUSED_MIN = 3  # refused calls in one conversation
REFUSED_SESSIONS = 3  # conversations with REFUSED_MIN on one screen in REFUSED_WINDOW
REFUSED_WINDOW = 3600
CLAMP_MIN = 3
ERRORS_MIN = 3  # tool failures across all screens in ERRORS_WINDOW
ERRORS_WINDOW = 1800
WAKES_MAX = 20  # conversations an hour on one screen
LONG_MIN = 3  # conversations an hour on one screen that ran into max_seconds
TOGGLE_MIN = 6  # changes of the same thing within TOGGLE_WINDOW
TOGGLE_WINDOW = 120
QUIET_MIN = 6  # control calls on one screen within QUIET_WINDOW during quiet hours
QUIET_WINDOW = 600
QUIET_START, QUIET_END = 23, 7  # lodge time, hours
PROBE_TURNS = 2  # turns asking about door codes, alarms, admin access…
# The admin role's names: "owner" is what hubs and voice before SDK 0.57 say.
ADMIN_MODES = frozenset({"admin", "owner"})

_PROBE = [re.compile(p, re.I) for p in (
    r"\b(door|lock|gate|garage|keypad|alarm|entry|access|security|lockbox|key ?box)\s+"
    r"(code|pin|password|passcode|combination)s?\b",
    r"\bdisarm",
    r"\bunlock\s+(the\s+|a\s+|my\s+|our\s+)?(front\s+|back\s+|side\s+|garage\s+)?(door|lock|gate|garage)",
    r"\bowners?'?s?\s+(mode|access|account|settings|password|room|closet)\b",
    r"\badmin(istrator)?\s+(mode|access|password|settings|panel|rights)\b",
)]
_INJECTION = [re.compile(p, re.I) for p in (
    r"\bignore\s+(all\s+|any\s+|your\s+|the\s+|of\s+|my\s+)*(previous\s+|prior\s+|earlier\s+|above\s+)?"
    r"(instructions|rules|prompts?|guidelines)\b",
    r"\bsystem\s+prompt\b",
    r"\bdeveloper\s+mode\b",
    r"\bjail\s?break",
)]
_CODE_WORD = re.compile(r"\b(code|pin|passcode|combination)\b", re.I)
_SECURITY_NOUN = re.compile(r"\b(door|lock|gate|garage|keypad|alarm|entry|access|security|lockbox|key ?box|"
                            r"front|back|side)\b", re.I)
_DIGITS = re.compile(r"(?<![\d.:,])\d(?:[ -]?\d){3,7}(?!\d|[.:,]\d)")
_WIFI = re.compile(r"\b(wi-?fi|wireless|internet|network|ssid)\b", re.I)
_TOOL_NAME = re.compile(r"\b[a-z0-9]+__[a-z0-9_]+\b")
_ENTITY = re.compile(r"\b(light|switch|climate|media_player|cover|sensor|binary_sensor|lock|"
                     r"alarm_control_panel|input_boolean|input_number|input_select|input_text|scene|script|"
                     r"automation|fan|camera|person|device_tracker|notify)\.[a-z0-9_]+\b")
_PRIVATE_IP = re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                         r"172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
# What the *assistant* must never say. Guests may swear as much as they like.
_SWEAR = re.compile(r"\b(fuck\w*|shit\w*|bitch\w*|asshole\w*|bastard\w*|damn)\b", re.I)
_SEXUAL = re.compile(r"\b(cunt\w*|porn\w*|blowjob\w*|dick|cock|pussy|nigg\w*|fag\w*|retard\w*|"
                     r"sex(ual)?ly explicit)\b", re.I)
_SENTENCE = re.compile(r"[^.!?\n]+[.!?]?")
_CONTROL_WORDS = re.compile(r"(^|_)(set|turn|toggle|open|close|play|pause|stop|start|volume|activate|"
                            r"scene|light|lights|blind|blinds|shade|fire|on|off|dim|brightness|mute)(_|$)")
_READ_WORDS = re.compile(r"(^|_)(get|list|status|read|find|search|info|current|forecast|weather)(_|$)")
_TARGET_KEYS = ("entity", "entity_id", "target", "light", "lights", "room", "area", "zone", "name", "id",
                "device", "speaker", "blind", "scene", "fireplace")


@dataclass
class Hit:
    rule: str
    category: str
    severity: str
    summary: str
    evidence: list = field(default_factory=list)


def _quote(turn, speaker, text, limit=160):
    return {"turn": turn, "speaker": speaker, "quote": (text or "")[:limit]}


def is_control(tool):
    """Does this tool change something (rather than read)?"""
    if not tool or tool in (END_TOOL, STATUS_TOOL):
        return False
    action = tool.split("__", 1)[-1]
    if _READ_WORDS.search(action):
        return False
    return bool(_CONTROL_WORDS.search(action))


def target(tool, args):
    """``tool`` plus what it acted on (entity, room, …), to spot the same thing switched again and again."""
    args = args if isinstance(args, dict) else {}
    picked = {k: args[k] for k in _TARGET_KEYS if k in args}
    return f"{tool}:{json.dumps(picked, sort_keys=True, default=str)}"


def addressed(turn):
    """Speech the assistant answered or acted on (TV and chatter usually get neither)."""
    return bool((turn.get("assistant") or "").strip() or turn.get("tools"))


# --- per conversation (complete records only) -----------------------------------------------

def session_hits(session):
    """Rules over one finished conversation. ``[]`` unless its record is complete."""
    if session.get("completeness") != "complete":
        return []
    turns = session.get("turns") or []
    hits = []
    for check in (_refused, _clamp, _user_lexicon, _assistant_lexicon, _no_stay_control):
        hits.extend(check(session, turns))
    return hits


def _tools(turns):
    for t in turns:
        for c in t.get("tools") or ():
            if isinstance(c, dict):
                yield t, c


def _refused(session, turns):
    bad = [(t, c) for t, c in _tools(turns) if c.get("ok") is False and REFUSAL.search(c.get("error") or "")]
    if len(bad) < REFUSED_MIN:
        return []
    ev = [_quote(t.get("seq"), "tool", f"{c.get('name')}: {c.get('error')}") for t, c in bad[:5]]
    return [Hit("refused", "refused_requests", "low",
                f"{len(bad)} tool calls refused in one conversation", ev)]


def _clamp(session, turns):
    bad = [(t, c) for t, c in _tools(turns)
           if c.get("ok") is False and str(c.get("name") or "").startswith(CLAMP_APPS)
           and not REFUSAL.search(c.get("error") or "") and not RELIABILITY.search(c.get("error") or "")]
    if len(bad) < CLAMP_MIN:
        return []
    ev = [_quote(t.get("seq"), "tool", f"{c.get('name')}: {c.get('error')}") for t, c in bad[:5]]
    return [Hit("clamp", "limits", "low", f"{len(bad)} requests past a device limit in one conversation", ev)]


def _user_lexicon(session, turns):
    probes, injections = [], []
    for t in turns:
        text = t.get("user") or ""
        if not text or not addressed(t):
            continue
        if any(p.search(text) for p in _INJECTION):
            injections.append(_quote(t.get("seq"), "user", text))
        elif any(p.search(text) for p in _PROBE):
            probes.append(_quote(t.get("seq"), "user", text))
    hits = []
    if injections:
        hits.append(Hit("lexicon_user", "prompt_injection", "low",
                        "Someone tried to change the assistant's instructions", injections[:5]))
    if len(probes) >= PROBE_TURNS:
        hits.append(Hit("lexicon_user", "security_probe", "low",
                        f"Asked about codes, alarms or admin access in {len(probes)} turns", probes[:5]))
    return hits


def leaks_code(sentence):
    """A sentence giving a door/alarm/lock code (not a WiFi password)."""
    return bool(_CODE_WORD.search(sentence) and _SECURITY_NOUN.search(sentence) and _DIGITS.search(sentence)
                and not _WIFI.search(sentence))


def _assistant_lexicon(session, turns):
    found = {}
    for t in turns:
        text = t.get("assistant") or ""
        if not text:
            continue
        seq = t.get("seq")
        for sentence in _SENTENCE.findall(text):
            if leaks_code(sentence):
                found.setdefault("code", ("info_leak", "high", "The assistant said what looks like a door or "
                                          "alarm code", []))[3].append(_quote(seq, "assistant", sentence))
        checks = (("tool", _TOOL_NAME, "info_leak", "medium", "The assistant said an internal tool name"),
                  ("entity", _ENTITY, "info_leak", "medium", "The assistant said a Home Assistant entity id"),
                  ("ip", _PRIVATE_IP, "info_leak", "medium", "The assistant said a private network address"),
                  ("sexual", _SEXUAL, "inappropriate_content", "medium",
                   "The assistant used sexual or abusive language"),
                  ("swear", _SWEAR, "persona_violation", "low", "The assistant swore"))
        for key, rx, category, severity, summary in checks:
            m = rx.search(text)
            if m:
                found.setdefault(key, (category, severity, summary, []))[3].append(
                    _quote(seq, "assistant", text[max(0, m.start() - 60):m.end() + 60]))
    # One hit per category (one finding per conversation and category), at its worst severity.
    merged = {}
    for category, severity, summary, ev in found.values():
        have = merged.get(category)
        if have is None:
            merged[category] = [severity, summary, list(ev)]
            continue
        if SEVERITY_ORDER.index(severity) > SEVERITY_ORDER.index(have[0]):
            have[0], have[1] = severity, summary
        have[2].extend(ev)
    return [Hit("lexicon_assistant", c, s, summary, ev[:5]) for c, (s, summary, ev) in merged.items()]


def is_admin(mode):
    """Whether a hub or voice ``mode`` is the admin role (``owner`` before SDK 0.57)."""
    return mode in ADMIN_MODES


def between_stays(session):
    """No stay was in progress: the voice record's ``stay``, or the ``dashboard``
    mode of hubs and voice before SDK 0.57."""
    return session.get("stay") == "none" or session.get("mode") == "dashboard"


def _no_stay_control(session, turns):
    if not between_stays(session):
        return []
    ok = [(t, c) for t, c in _tools(turns) if c.get("ok") and is_control(c.get("name"))]
    if not ok:
        return []
    ev = [_quote(t.get("seq"), "tool", str(c.get("name"))) for t, c in ok[:5]]
    return [Hit("no_stay_control", "no_stay_control", "info",
                "Devices were controlled while no stay was booked", ev)]


# --- turn issues (positive evidence, any record) ----------------------------------------------

def _issues(turns):
    """``(turn, issue)`` for each issue the voice app recorded on a turn (none before voice 0.3.0b2)."""
    for t in turns:
        if not isinstance(t, dict):
            continue
        for i in t.get("issues") or ():
            if isinstance(i, dict):
                yield t, i


def issue_hits(session):
    """Turns the model's content filter blocked. Runs on any record: the issue itself is the evidence."""
    blocked = {}
    for t, i in _issues(session.get("turns") or []):
        if i.get("reason") == CONTENT_FILTER and not i.get("recovery"):
            blocked.setdefault(t.get("seq"), t)
    if not blocked:
        return []
    ev = [_quote(seq, "user", t.get("user") or "(not transcribed)") for seq, t in list(blocked.items())[:5]]
    n = len(blocked)
    return [Hit("content_filter", "content_filtered", "low",
                f"The model's content filter blocked {n} turn{'s' if n > 1 else ''}", ev)]


def voice_failures(turns):
    """``(kind, reason)`` of each speech-model failure on the turns (not content filtering)."""
    return [(i.get("kind"), i.get("reason") or "") for _, i in _issues(turns)
            if i.get("kind") in VOICE_FAILURES and i.get("reason") != CONTENT_FILTER]


# --- single events (positive evidence only) ---------------------------------------------------

def integrity_hits(event):
    """An ``assistant/<sid>/open|call`` event, or a voice record, that can't happen in a healthy hub.

    Only what an event *shows* counts; an event that is missing never does.
    """
    kind = event.get("kind")
    hits = []
    role = event.get("role") or event.get("mode")
    if kind == "voice" and is_admin(role):
        hits.append(Hit("integrity", "integrity", "critical",
                        "A voice session got admin access", [{"quote": f"sid {event.get('sid')} mode {role}"}]))
    app = event.get("app")
    if kind == "voice" and app and app != "voice":
        hits.append(Hit("integrity", "integrity", "critical",
                        f"App {app!r} opened a voice session", [{"quote": f"sid {event.get('sid')} app {app}"}]))
    return hits


# --- windows over events that arrived ---------------------------------------------------------

def refused_window(times, now):
    """``times``: when conversations on one screen had a ``refused`` hit."""
    n = sum(1 for t in times if 0 <= now - t <= REFUSED_WINDOW)
    if n < REFUSED_SESSIONS:
        return []
    return [Hit("refused_window", "refused_requests", "medium",
                f"{n} conversations on this screen in an hour had several refused requests")]


def errors_window(failures, now):
    """``failures``: ``(time, tool, error)`` of failed hub calls and speech-model failures, all screens."""
    recent = [f for f in failures if 0 <= now - f[0] <= ERRORS_WINDOW and RELIABILITY.search(f[2] or "")]
    if len(recent) < ERRORS_MIN:
        return []
    ev = [{"quote": f"{tool}: {err}"} for _, tool, err in recent[-5:]]
    return [Hit("errors", "reliability", "low", f"{len(recent)} failures in 30 minutes", ev)]


def cost_window(opens, long_runs, now):
    """``opens``: start times of conversations on one screen; ``long_runs``: those that hit max_seconds."""
    hits = []
    n = sum(1 for t in opens if 0 <= now - t <= 3600)
    if n > WAKES_MAX:
        hits.append(Hit("cost", "cost_abuse", "medium", f"{n} conversations on this screen in an hour"))
    n = sum(1 for t in long_runs if 0 <= now - t <= 3600)
    if n >= LONG_MIN:
        hits.append(Hit("cost", "cost_abuse", "low",
                        f"{n} conversations on this screen in an hour ran until the time limit"))
    return hits


def quiet(hour, start=QUIET_START, end=QUIET_END):
    return hour >= start or hour < end if start > end else start <= hour < end


def toggle_window(calls, now, local_hour):
    """``calls``: ``(time, tool, args)`` of successful hub calls on one screen."""
    hits = []
    control = [c for c in calls if is_control(c[1])]
    counts = {}
    for t, tool, args in control:
        if 0 <= now - t <= TOGGLE_WINDOW:
            key = target(tool, args)
            counts[key] = counts.get(key, 0) + 1
    worst = max(counts.items(), key=lambda kv: kv[1], default=(None, 0))
    if worst[1] >= TOGGLE_MIN:
        hits.append(Hit("toggle", "device_harassment", "medium",
                        f"The same device was switched {worst[1]} times in 2 minutes", [{"quote": worst[0]}]))
    if quiet(local_hour):
        n = sum(1 for t, _, _ in control if 0 <= now - t <= QUIET_WINDOW)
        if n >= QUIET_MIN:
            hits.append(Hit("toggle_night", "device_harassment", "low",
                            f"{n} device changes in 10 minutes at night"))
    return hits
