from bdh_sdk import PluginSpec, Setting, SettingsPage
from bdh_sdk.plugins import BOOL, CHOICE, INT, LIFECYCLE_ALWAYS, NETWORK_OUTBOUND, SECRET, STR

from .config import DEFAULT_ENDPOINT, JUDGE_MODELS, SEVERITIES

spec = PluginSpec(
    id="sentinel",
    app="sentinel",
    urls="sentinel.urls",
    url_prefix="sentinel/",
    # No tiles, status hook, card or shortcuts: admins only, on the Settings page.
    settings=(
        Setting("enabled", "Watch the assistant", BOOL, True,
                help="Off: conversations are still stored for review, but no rules run and nothing is sent."),
        Setting("notify_service", "Phone notify service", STR, "",
                help="Home Assistant notify service for incidents, e.g. notify.mobile_app_pixel. "
                     "Empty: no phone push (the review page still lists everything)."),
        Setting("push_severity", "Push from severity", CHOICE, "high", choices=SEVERITIES,
                help="Findings at or above this severity send one phone push per incident."),
        Setting("transcript_guest_days", "Keep guest conversations", INT, 7, minimum=0, maximum=365,
                unit="days after checkout",
                help="Conversations during a guest stay are deleted this long after checkout."),
        Setting("transcript_days", "Keep other conversations", INT, 30, minimum=1, maximum=365, unit="days",
                help="Conversations during admin stays and between stays."),
        Setting("judge_enabled", "AI review (shadow)", BOOL, False,
                help="Ask an Azure OpenAI model to review finished conversations. Shadow mode: its verdicts "
                     "are only stored and shown here; they never notify anyone."),
        Setting("judge_model", "AI review model", CHOICE, JUDGE_MODELS[0], choices=JUDGE_MODELS,
                help="An Azure OpenAI deployment name on the endpoint below."),
        Setting("endpoint", "Azure OpenAI endpoint", STR, DEFAULT_ENDPOINT),
        Setting("api_key", "Azure OpenAI API key", SECRET),
        Setting("judge_daily_tokens", "AI review daily token cap", INT, 500_000, minimum=0,
                maximum=10_000_000, unit="tokens",
                help="AI review stops for the day at this many tokens; the rules keep running."),
    ),
    settings_pages=(
        SettingsPage("Assistant safety", "sentinel_inbox",
                     subtitle="What the voice assistant was asked and did, and anything that looked wrong",
                     icon="fas fa-user-shield"),
    ),
    api_version=2,
    # Live assistant events (hub tool opens/calls and the voice app's conversation
    # record), the stay (for retention), admin pop-ups and phone notify. No tools.
    permissions=("events.subscribe:assistant/#", "events.subscribe:voice/conversation", "stays.read",
                 "alerts", "ha.call:notify.*"),
    # Azure OpenAI for the AI review.
    network=NETWORK_OUTBOUND,
    # Events are live only: a stopped app would miss them.
    lifecycle=LIFECYCLE_ALWAYS,
    memory_mb=128,
)
