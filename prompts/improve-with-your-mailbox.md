# Prompt: improve otpsieve with my mailbox

Copy everything below the line into your coding agent (Claude Code, Codex, Cursor, …). Run it
inside a clone of https://github.com/saphid/otpsieve. The agent never sees your codes or your mail
text, only shapes and skeletons, unless you choose to show it more.

---

You are helping improve **otpsieve**, an open-source tool that pulls one-time codes out of emails.
You will run it on my mailbox, find where it is wrong, and turn those emails into redacted test
cases for a pull request.

**Rules. Follow them exactly.**
- Never print, store, paste or commit a real code, link, email address, name, account number or
  raw email text.
- Do not read my mail with any tool other than `otpsieve audit` / `otpsieve audit --show` (shapes and
  vocabulary skeletons only) and `otpsieve contribute` (already redacted).
- Do not move, delete, flag or send any mail. otpsieve only reads.
- Ask me before opening the PR, and show me every line you plan to add.

**Steps**

1. Install the clone in a virtual environment (`uv venv && uv pip install -e .`, or
   `python -m venv .venv && .venv/bin/pip install -e .`). Check that
   `PYTHONPATH=src python -m unittest discover -s tests` passes.
2. Ask me where my mail is:
   - an IMAP account: I'll set `OTPSIEVE_IMAP_PASSWORD` myself with an app password, and you use
     `imaps://me@host` with a shortcut such as `gmail`, `fastmail` or `icloud`;
   - an exported `.mbox`, a Maildir, or a folder of `.eml`/`.emlx` files (Apple Mail keeps them
     under `~/Library/Mail`).

   Then run `otpsieve audit SOURCE --since 365d --out /tmp/otpsieve-audit.json`.
3. Read the report. For each flagged row, decide from `subject`, `context`, `suspect_shape` and
   `from_domain` whether it is likely:
   - (a) a missed code;
   - (b) a wrong code;
   - (c) a sign-in *link* with no code;
   - (d) not auth mail at all: newsletters, receipts, shipping, promos.

   `also` lists messages from the same sender with matching skeletons. The excerpt can hide a
   difference earlier in the message. If the code's purpose is unclear, compare
   `otpsieve audit SOURCE --show REF` for the row and its `also` refs before dismissing the group.
   Ask once per distinct finding.
   A `hint` is a guess that saves time, not a verdict: `link` and `sign_in_notice` usually mean no code
   was sent, `promo_or_booking` usually means (d) but can be a login code above a sale footer.
   Group similar rows by sender domain and wording.
4. For every (a) or (b), ask me to open the message myself and confirm. Then ask me to save it as
   `.eml` somewhere under `/tmp`.
5. Run `otpsieve contribute /tmp/message.eml`.
   - Show me the redacted text, and point out anything that still looks personal: names, streets,
     company or customer details.
   - Rerun with `--replace "Real=Invented"` for each until it's clean. Use `--keep` only for a brand
     name the case depends on.
6. Run `otpsieve contribute … --expect tN --note "<sender type>: <what goes wrong>"` (or
   `--expect none` for a wrong code). Check that the original and redacted results match. If they
   don't, the redaction changed the behaviour, so fix it before going on.
7. Append the JSON lines to `cases/contributed.jsonl` and run the unit tests (the new cases will
   show as `known_miss`).
8. Optional, if I want a fix:
   - Change `src/otpsieve/_extract.py` as narrowly as possible, so the new cases pass.
   - Run `PYTHONPATH=src python -m unittest discover -s tests` and `PYTHONPATH=src:. python -m verify`
     (no new failures).
   - Run `PYTHONPATH=src:. python conformance/build.py`. Explain every changed reference answer.
   - Remember: a wrong code is worse than a missed one, so never make it return more without a test
     showing it doesn't hit promos, orders or phone numbers.
9. Show me the full diff. Once I approve, delete `/tmp/otpsieve-audit.json` and the saved `.eml`
   files, then open a pull request titled "cases: N contributed cases from <mail provider> audit".
