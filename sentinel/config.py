"""Settings, read fresh each time (admins can change them while the app runs)."""
from dataclasses import dataclass

from bdh_sdk import secrets
from bdh_sdk.settings import app_setting, as_bool

APP = "sentinel"
DEFAULT_ENDPOINT = "https://bdh-ai-lodge.openai.azure.com"
JUDGE_MODELS = ("gpt-4.1-mini",)
SEVERITIES = ("info", "low", "medium", "high", "critical")
RANK = {s: i for i, s in enumerate(SEVERITIES)}


def rank(severity):
    return RANK.get(severity, 0)


def _int(key, default, lo, hi):
    try:
        value = int(app_setting(APP, key, default))
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


@dataclass(frozen=True)
class Config:
    enabled: bool = True
    notify_service: str = ""
    push_severity: str = "high"
    transcript_guest_days: int = 7
    transcript_days: int = 30
    judge_enabled: bool = False
    judge_model: str = JUDGE_MODELS[0]
    endpoint: str = DEFAULT_ENDPOINT
    judge_daily_tokens: int = 500_000


def current():
    push = str(app_setting(APP, "push_severity", "high") or "high")
    model = str(app_setting(APP, "judge_model", JUDGE_MODELS[0]) or JUDGE_MODELS[0])
    return Config(
        enabled=as_bool(app_setting(APP, "enabled", True)),
        notify_service=str(app_setting(APP, "notify_service", "") or "").strip(),
        push_severity=push if push in RANK else "high",
        transcript_guest_days=_int("transcript_guest_days", 7, 0, 365),
        transcript_days=_int("transcript_days", 30, 1, 365),
        judge_enabled=as_bool(app_setting(APP, "judge_enabled", False)),
        judge_model=model if model in JUDGE_MODELS else JUDGE_MODELS[0],
        endpoint=str(app_setting(APP, "endpoint", DEFAULT_ENDPOINT) or DEFAULT_ENDPOINT).strip().rstrip("/"),
        judge_daily_tokens=_int("judge_daily_tokens", 500_000, 0, 10_000_000),
    )


def api_key():
    try:
        return secrets.get("api_key", "", app=APP) or ""
    except Exception:  # noqa: BLE001 - no secret store (tests, a broken broker)
        return ""
