"""Background worker: takes events off a queue, keeps time-based jobs going.

The event handlers only queue (the hub drops an event whose delivery takes
over 3 s); the worker thread does the database work. Every few minutes it
asks the voice app to re-send the final records of conversations that ended
while this app was down or an event was lost (``sentinel/sync``).
"""
import logging
import os
import queue
import sys
import threading
import time
from datetime import timedelta

log = logging.getLogger(__name__)

TOPICS = ("assistant/#", "voice/conversation")
SYNC_TOPIC = "sentinel/sync"
TICK_S = 60
SYNC_EVERY = 900
SYNC_OVERLAP = timedelta(minutes=20)
PRUNE_EVERY = 3600
DEADLINE_S = 600  # a loop running longer than this means the worker is wedged
QUEUE_SIZE = 2000

_started = False
_start_lock = threading.Lock()
_queue = queue.Queue(maxsize=QUEUE_SIZE)
_wake = threading.Event()
_busy_since = None
_subscriptions = []
dropped = 0


def _is_runtime(path):
    parts = path.replace("\\", "/").split("/")
    return parts[-3:] == ["bdh_sdk", "runtime", "__main__.py"]


def in_container(argv=None):
    argv = sys.argv if argv is None else argv
    return bool(argv) and _is_runtime(argv[0])


def should_start(argv=None):
    """Only in the app's own container: events reach the container, not the hub process."""
    if os.environ.get("BDH_SENTINEL_WORKER", "").lower() in ("0", "false", "off", "no"):
        return False
    return in_container(argv)


def on_event(event):
    """Event handler: queue only, never block."""
    global dropped
    try:
        _queue.put_nowait((event.topic, event.data))
        _wake.set()
    except queue.Full:
        dropped += 1
        log.warning("sentinel: event queue full, dropped %s (%d so far)", event.topic, dropped)


def subscribe():
    from bdh_sdk import events

    for pattern in TOPICS:
        try:
            _subscriptions.append(events.subscribe(pattern, on_event))
        except Exception:
            log.exception("sentinel: could not subscribe to %s", pattern)


def request_sync(since):
    from bdh_sdk import events

    try:
        events.publish(SYNC_TOPIC, {"since": since.isoformat()})
    except Exception:
        log.exception("sentinel: could not ask for missed conversations")


def schema_ready():
    from django.apps import apps
    from django.db import connection

    try:
        tables = set(connection.introspection.table_names())
    except Exception:
        return False
    finally:
        connection.close()
    return all(m._meta.db_table in tables for m in apps.get_app_config("sentinel").get_models())


def wait_for_schema(sleep=time.sleep, ready=None, timeout=600):
    ready = schema_ready if ready is None else ready
    waited = 0
    while not ready():
        if waited >= timeout:
            log.warning("sentinel: tables still missing after %s s; starting anyway", timeout)
            return False
        sleep(1)
        waited += 1
    return True


class Jobs:
    """The time-based jobs, each at its own pace."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.synced = None
        self.pruned = None

    def run(self, now):
        from . import ingest, judge, retention

        last_alive = ingest.kv_get("alive_at")
        ingest.kv_set("alive_at", now.isoformat())
        t = self.clock()
        if self.synced is None or t - self.synced >= SYNC_EVERY:
            since = now - SYNC_OVERLAP
            if self.synced is None and last_alive:
                since = min(since, ingest._dt(last_alive) - SYNC_OVERLAP)
            self.synced = t
            request_sync(since)
        ingest.sweep_idle(now)
        if self.pruned is None or t - self.pruned >= PRUNE_EVERY:
            self.pruned = t
            retention.prune(now)
        judge.tick(now)


def _drain(handle, close, limit=100_000):
    n = 0
    while n < limit:
        try:
            topic, data = _queue.get_nowait()
        except queue.Empty:
            break
        try:
            handle(topic, data)
        except Exception:
            log.exception("sentinel: could not handle %s", topic)
        n += 1
    if n:
        close()
    return n


def _run():
    from django.db import close_old_connections
    from django.utils import timezone

    from . import ingest

    wait_for_schema()
    subscribe()
    jobs = Jobs()
    next_jobs = 0.0
    global _busy_since
    while True:
        _wake.wait(max(0.1, next_jobs - time.monotonic()))
        _wake.clear()
        _busy_since = time.monotonic()
        try:
            close_old_connections()
            _drain(ingest.handle, close_old_connections)
            if time.monotonic() >= next_jobs:
                next_jobs = time.monotonic() + TICK_S
                jobs.run(timezone.now())
        except Exception:
            log.exception("sentinel: loop failed")
        finally:
            _busy_since = None
            close_old_connections()


def overdue(now=None):
    since = _busy_since
    now = time.monotonic() if now is None else now
    return since is not None and now - since > DEADLINE_S


def _liveness(exit=os._exit):
    while True:
        time.sleep(15)
        if overdue():
            log.error("sentinel: loop stuck for over %s s; exiting for a restart", DEADLINE_S)
            exit(70)


def start():
    global _started
    with _start_lock:
        if _started:
            return
        _started = True
    threading.Thread(target=_run, daemon=True, name="sentinel-worker").start()
    threading.Thread(target=_liveness, daemon=True, name="sentinel-liveness").start()
