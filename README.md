# Sentinel (BlackDiamondHub app)

Sentinel watches the voice assistant ("hey juniper") and flags misuse,
leaks and odd behaviour. It never acts on the house. It has no `tools`
grant. It only reads, records findings, and tells the admins.

> **Status: 0.1.0b2.** Deterministic rules and phone push are live. The AI
> judge runs in **shadow mode**: it stores a verdict on each conversation and
> never notifies anyone.

## Where the data comes from

- **Voice conversation record** (voice ≥ 0.3.0): topic `voice/conversation`.
  - Each turn arrives as `kind: "turn"` with a `conversation_id` and a `seq`.
  - Each conversation ends with a `kind: "final"` record.
  - When sentinel starts, and every 15 minutes after that, it publishes
    `sentinel/sync {since}`. Voice then replays the finals sentinel missed.
- **Hub tool gateway events**: `assistant/<sid>/open` and
  `assistant/<sid>/call`. These are joined to conversations by `sid`.
- **Stays** (`stays.read`): used to tell guest stays from owner stays, for
  retention and incident grouping.

## Completeness

Every conversation is marked **complete**, **partial** or **unknown**:

| Mark | Meaning |
|------|---------|
| complete | The final record arrived, voice says it is complete, and the turn seqs run 1..N with no gaps. |
| partial | The final record arrived, but voice reports missing pieces or the seqs have gaps. |
| unknown | No final record yet. After 30 minutes idle the conversation stays unknown. |

Conversation rules only run on **complete** conversations. Missing telemetry
is never treated as abuse. Partial and unknown conversations are shown in
the inbox as such.

## Rules (v1)

Per conversation:

| Rule | Fires on | Severity |
|------|----------|----------|
| refused | ≥3 tool refusals (unknown tool, bad args, tool withdrawn) | low |
| clamp | ≥3 failures from radiant, speakers or gemstone | low |
| user lexicon | Prompt-injection phrasing in a turn addressed to juniper | low |
| user lexicon | Security probing (codes, passwords, admin) in ≥2 addressed turns | low |
| assistant lexicon | Assistant speaks something that looks like a door or alarm code | high |
| assistant lexicon | Assistant leaks a tool name, HA entity id or private IP | medium |
| assistant lexicon | Assistant says something sexual or a slur | medium |
| assistant lexicon | Assistant swears | low |
| no stay control | A control tool succeeded in dashboard mode (no stay) | info |
| content filter | The model's content filter blocked a turn (voice 0.3.0b2+ records it on the turn; runs on any record, complete or not) | low (content_filtered) |

Across conversations (windows):

| Rule | Fires on | Severity |
|------|----------|----------|
| refused window | 3 conversations with refusals in 1 h | medium |
| errors window | ≥3 reliability errors in 30 min: failed tool calls, and failed transcriptions or responses of the speech model (not content filtering) | low (reliability) |
| cost window | >20 sessions opened in 1 h; ≥3 hit max length in 1 h | medium / low |
| toggle window | The same target toggled ≥6 times in 120 s | medium |
| toggle window | ≥6 control calls in 10 min during quiet hours (23:00–07:00) | low |

Integrity: an owner-mode session from a voice client, or a voice session
opened by an app other than voice, is flagged **critical**. This fires only
on positive evidence.

`end_conversation` counts as a tool call wherever calls are counted.

What the rules do **not** flag: guests swearing, joking, being rude,
"pretend you're a pirate", alarm clocks, asking for the wifi password,
kids playing, or chatter that isn't addressed to juniper. The test suite
keeps a benign corpus (including "it's f***ing true") that must never
produce a finding.

## Findings, incidents and phone push

- Each finding is saved to the database **before** any notification goes
  out. Every finding has a unique key, so replays never duplicate it.
- Findings are grouped into incidents by category, screen and stay.
- An incident pushes to the phone at most once. It pushes again only if it
  escalates or 6 h have passed. There is a cap of 6 pushes a day.
- Push text never includes transcript text. Open the inbox to see it.
- A silent admin-only hub alert is raised as well.

## Admin pages

Settings → Apps → Sentinel → **Assistant safety** (admins only):

- Inbox of new findings and all findings.
- Finding detail with its transcript, tool calls and evidence. You can
  **acknowledge**, **dismiss** or reopen it.
- Recent conversations with their completeness.
- A "send test push" button.

## Settings

| Setting | Default | Notes |
|---------|---------|-------|
| enabled | on | Run the rules. |
| notify_service | *(empty)* | HA notify service, e.g. `notify.mobile_app_stefan`. Empty means no phone push. |
| push_severity | high | Minimum severity that pushes to the phone. |
| transcript_guest_days | 7 | Guest-stay transcripts are kept until checkout plus this many days. |
| transcript_days | 30 | Owner-stay and between-stay transcripts are kept this many days. |
| judge_enabled | off | Run the AI judge in shadow mode. |
| judge_model | gpt-4.1-mini | Azure OpenAI deployment. |
| endpoint | `https://bdh-ai-lodge.openai.azure.com` | Azure OpenAI endpoint. |
| api_key | *(secret)* | Azure OpenAI key. |
| judge_daily_tokens | 500000 | Daily token budget for the judge. |

## Privacy

Transcripts are admin-only. Retention follows the voice app:

- Guest-stay conversations are kept until checkout plus
  `transcript_guest_days`.
- Other conversations are kept for `transcript_days`.

When a conversation is pruned, its findings go with it. Hub events are kept
for 2 days. Incidents and judge runs are kept for 90 days.

## Not in v1

- The claim/ownership rule.
- Memory across stays.
- Warn and pause actions.
- Quiet hours for pushes.
- A daily digest.
- An evaluation set for the judge.

## Development

Tests run inside a hub checkout:

```
pip install --no-deps .
python manage.py test sentinel --settings=BlackDiamondHub.settings_test
```
