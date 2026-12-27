# otpsieve

**An email goes in; the one-time code (or nothing) comes out.**

otpsieve finds the OTP, 2FA, verification or sign-in code in an email, and can also find magic
sign-in links. It's made for scripts and AI agents that have to get through "we've emailed you a
code" without a person copying it across.

- **Deterministic.** Regex passes, no model, no LLM: the same email always gives the same answer.
  [How it works →](docs/how-it-works.md)
- **Would rather say nothing than be wrong.** Promo, voucher, booking, order, account, phone,
  card-ending, year, price, brand-name and version numbers are rejected, even next to the word "code".
- **Private and dependency-free.** Standard-library Python 3.11+. It sees only what you pass in,
  makes no network calls (except the optional IMAP reader), and stores and logs nothing.
- **Hard to stall.** Every pass is linear-time, so padded or broken HTML can't hang it.

```console
$ uv tool install git+https://github.com/saphid/otpsieve       # or pipx install git+https://…
$ otpsieve message.eml --raw
482913
```

## Five ways in

| you have | use |
|---|---|
| Python | `from otpsieve import extract, extract_eml` |
| a file or a pipe | `otpsieve message.eml` → JSON, exit 0 if a code was found |
| an inbox | `otpsieve imap imaps://you@fastmail.com@fastmail --wait 120 --from github.com --raw` |
| an AI agent | `otpsieve mcp`, an MCP server (`claude mcp add otpsieve -- otpsieve mcp`) |
| anything else | `otpsieve serve`, a local HTTP API: `POST /extract` |

```python
from otpsieve import extract, extract_eml

res = extract(subject="Your Acme sign-in code", body=html_or_text)
res.code           # '482913', or None
res.confidence     # 'high' | 'med' | 'low' | None
res.auth_context   # True if this reads like sign-in mail, even when no code was found
extract_eml(raw_bytes, include_links=True).links   # verified https sign-in links
```

Every interface returns the same JSON:
`{"code", "raw_code", "confidence", "auth_context", "links"}`.

**Gmail, Fastmail, iCloud, Apple Mail, Outlook, Gmail API, MCP clients and HTTP setups:**
[docs/integrations.md](docs/integrations.md).

## What it handles

- Digits (`482913`), spaced or hyphenated (`482 913`, `4829-1375`), prefixed (`G-482913`)
- Uppercase alphanumeric (`7F3K9Q`), letter-only (`QHFKXWT`, Bluesky's `ABCDE-FGHIJ`), mixed case
  (Notion's `QvZkmx`), Steam Guard (`K7QX2`), Instagram's 10-digit codes
- Codes in the subject, the body, or flattened HTML where the code is glued to the next word
- Unusual wording: "enter the following special access code into the security dialog",
  "use 4829137 as Microsoft account security code"

## Accuracy

There is no public email-OTP benchmark, so two numbers are reported.

- **Real mail (private).** 3,294 auth-related emails from one mailbox, 2005–2026.
  - otpsieve returns 684 codes.
  - Every one was checked in a blind review of the code's shape and the wording around it, never
    the code itself. No wrong code is known.
  - 141 emails were confirmed to have no code, and otpsieve returns nothing for any of them.
  - None of that mail is in this repo.
- **Synthetic (in this repo).** `python -m verify` builds 981 labelled cases (721 with a code, 260
  hard negatives) and runs about 10,000 metamorphic checks:

  | precision | recall | false positives on hard negatives |
  |---|---|---|
  | 99.2% | 92.1% | 1.5% |

  Every known failure is listed with its root cause in `verify/known_failures.json`, and CI fails
  if a new one appears.

## Help it learn your mail

Run `otpsieve audit` on your own mailbox. It lists messages where otpsieve may be wrong, showing
code shapes and vocabulary skeletons only, never codes or free text. `otpsieve contribute` then
turns one of those emails into a redacted test case for a PR. See
[CONTRIBUTING.md](CONTRIBUTING.md), or hand
[prompts/improve-with-your-mailbox.md](prompts/improve-with-your-mailbox.md) to your coding agent.

## Limits

- English wording. Other languages work only where the code sits next to an English-style label.
- It finds the code; it doesn't vouch for the sender. Filter by sender before trusting a code (`--from`).
- Some letter-only codes in running text are deliberately left alone, because they look too much
  like words.

## Development

```console
$ PYTHONPATH=src python -m unittest discover -s tests     # unit, interface, contributed and conformance tests
$ PYTHONPATH=src:. python -m verify                       # synthetic harness and ratchet
$ PYTHONPATH=src:. python -m verify.agent_triage          # offline mailbox triage exercise
$ PYTHONPATH=src:. python conformance/build.py            # refresh reference answers after an extractor change
```

The triage exercise runs `audit` and `show` on ten invented messages in a temporary mbox.
It compares scripted decisions about which misses to ask the user to confirm. For this exercise,
a promo hint needs both “enter” and “account” in the longer skeleton to warrant confirmation.
Checking only the first message in a group misses a login. Asking about every match repeats
the same question. The `ask once per finding` script compares the subject and body skeletons
within each group. No model or mail account is involved.

Add `--task` to see the instructions and redacted evidence. Pipe a JSON array of selected refs
into the same command with `--score` to grade your answer. Either copy of a repeated finding
earns credit. Each missed finding or extra ref, including a second copy, counts as an error.
The command exits with status 1 for any errors.

Porting to another language? `conformance/cases.jsonl` holds every synthetic case with this
implementation's answer. A port that matches every `reference` behaves the same.

## Licence

MIT
