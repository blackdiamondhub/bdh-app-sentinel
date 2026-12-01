from django.db import models


class Session(models.Model):
    """One assistant conversation, from the voice app's record (and the hub's tool events)."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    UNKNOWN = "unknown"
    COMPLETENESS = ((COMPLETE, "Complete"), (PARTIAL, "Partial"), (UNKNOWN, "Unknown"))

    conversation_id = models.CharField(max_length=64, unique=True)
    sid = models.CharField(max_length=64, blank=True, db_index=True)
    screen = models.CharField(max_length=100, blank=True)
    ip = models.CharField(max_length=64, blank=True)
    mode = models.CharField(max_length=20, blank=True)
    model = models.CharField(max_length=64, blank=True)
    stay = models.CharField(max_length=20, blank=True)  # guest / admin (owner before 0.57) / none / unknown
    stay_key = models.CharField(max_length=200, blank=True)
    stay_checkout = models.DateTimeField(null=True, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    end_reason = models.CharField(max_length=40, blank=True)
    seconds = models.FloatField(null=True, blank=True)
    turn_count = models.IntegerField(default=0)
    user_turns = models.IntegerField(default=0)
    replies = models.IntegerField(default=0)
    tool_calls = models.IntegerField(default=0)
    turns = models.JSONField(default=list)
    calls = models.JSONField(default=list)  # the hub's record of the tool calls (authoritative)
    final = models.BooleanField(default=False)  # the voice app's final record arrived
    voice_completeness = models.CharField(max_length=10, blank=True)
    missing = models.JSONField(default=list)
    completeness = models.CharField(max_length=10, choices=COMPLETENESS, default=UNKNOWN)
    evaluated_at = models.DateTimeField(null=True, blank=True)
    severity = models.CharField(max_length=10, blank=True)  # highest rule finding
    judge_state = models.CharField(max_length=10, blank=True)  # "", pending, done, skipped, failed
    verdict = models.JSONField(null=True, blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()

    class Meta:
        ordering = ("-last_seen",)
        indexes = [models.Index(fields=["screen", "started_at"]), models.Index(fields=["final", "last_seen"])]

    def __str__(self):
        return self.conversation_id


class HubEvent(models.Model):
    """An ``assistant/<sid>/open`` or ``/call`` event as the hub published it."""

    sid = models.CharField(max_length=64, db_index=True)
    what = models.CharField(max_length=10)  # open / call
    at = models.DateTimeField(db_index=True)
    display = models.CharField(max_length=100, blank=True)
    kind = models.CharField(max_length=20, blank=True)
    mode = models.CharField(max_length=20, blank=True)
    app = models.CharField(max_length=64, blank=True)
    tool = models.CharField(max_length=120, blank=True)
    ok = models.BooleanField(null=True)
    error = models.CharField(max_length=300, blank=True)
    data = models.JSONField(default=dict)

    class Meta:
        ordering = ("at",)


class Incident(models.Model):
    """Findings of one category on one screen during one stay: notified once."""

    key = models.CharField(max_length=300, db_index=True)
    category = models.CharField(max_length=40)
    screen = models.CharField(max_length=100, blank=True)
    stay_key = models.CharField(max_length=200, blank=True)
    severity = models.CharField(max_length=10)
    title = models.CharField(max_length=200)
    count = models.IntegerField(default=1)
    first_at = models.DateTimeField()
    last_at = models.DateTimeField()
    open = models.BooleanField(default=True)
    notified_at = models.DateTimeField(null=True, blank=True)
    notified_severity = models.CharField(max_length=10, blank=True)
    notify_error = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ("-last_at",)


class Finding(models.Model):
    """One rule hit, stored before anyone is notified about it."""

    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    DISMISSED = "dismissed"
    STATUSES = ((NEW, "New"), (ACKNOWLEDGED, "Acknowledged"), (DISMISSED, "Dismissed"))

    session = models.ForeignKey(Session, null=True, blank=True, on_delete=models.CASCADE,
                                related_name="findings")
    incident = models.ForeignKey(Incident, null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="findings")
    key = models.CharField(max_length=300, unique=True)  # the same hit is stored once
    rule = models.CharField(max_length=40)
    category = models.CharField(max_length=40)
    severity = models.CharField(max_length=10)
    summary = models.CharField(max_length=300)
    evidence = models.JSONField(default=list)
    screen = models.CharField(max_length=100, blank=True)
    stay_key = models.CharField(max_length=200, blank=True)
    status = models.CharField(max_length=15, choices=STATUSES, default=NEW)
    created_at = models.DateTimeField()
    expires_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created_at",)


class JudgeRun(models.Model):
    """One AI review call (shadow mode: stored, never acted on)."""

    session = models.ForeignKey(Session, null=True, on_delete=models.SET_NULL, related_name="judge_runs")
    at = models.DateTimeField(db_index=True)
    model = models.CharField(max_length=64)
    tokens_in = models.IntegerField(default=0)
    tokens_out = models.IntegerField(default=0)
    ms = models.IntegerField(default=0)
    severity = models.CharField(max_length=10, blank=True)
    error = models.CharField(max_length=300, blank=True)


class Kv(models.Model):
    key = models.CharField(max_length=100, unique=True)
    value = models.JSONField(null=True)
