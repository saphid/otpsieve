# Contributing: make otpsieve better with your own mailbox

The best way to improve otpsieve is to run it on mail it has never seen and report where it goes
wrong. Your mail never leaves your machine. What you send is a **redacted test case**: the email's
structure and wording, with every code, number, link, address and name swapped for invented values.

## The loop

1. **Audit.** Run otpsieve over your mail and list the messages it may have got wrong. The report
   holds code *shapes* (`999999`, `AaAaaa`) and a skeleton of fixed auth vocabulary. It contains no
   codes and no free text.

   ```console
   $ otpsieve audit imaps://you@fastmail.com@fastmail --since 180d --out audit.json   # or an .mbox / Maildir / folder
   $ otpsieve audit SOURCE --show REF        # one flagged message, still as a skeleton
   ```

   Flags:
   - `code_shaped_token_near_code_word`: a code-looking token right after "code", "PIN" and so on, where nothing was found
     (tokens named as another kind of code, such as "discount code" or "postal code", are left out);
   - `auth_mail_no_code`: reads like sign-in mail, nothing found (often a link-only email, which is fine);
   - `low_confidence`: a code was found by the least certain pass.

   Mail from one sender that trips the same check in the same wording is listed once, with the other
   messages under `also`. `flag_counts` still counts every message.

   Some rows carry a `hint`, so you can check them last: `link` (a sign-in link), `sign_in_notice`
   ("new sign-in, was this you?") or `promo_or_booking` (shop or booking wording near the token).
   A hint is a guess: a login code above a sale footer also gets `promo_or_booking`.

2. **Decide.** For each flagged message, open it in your own mail client and look. Is there a code
   that otpsieve missed, or did it return the wrong token?

3. **Redact.** Save that email as `.eml` (most clients: File → Save As / Download message) and run:

   ```console
   $ otpsieve contribute message.eml --replace "YourName=Sam" --replace "Your Street=Main Street"
   ```

   - **What it prints:** the redacted subject and body, with every replaced token labelled `t1`,
     `t2`, …, and what otpsieve returns for the original and for the redacted copy. The real code
     never appears.
   - **What to do:** read the redacted text. Add more `--replace` flags for anything still
     personal: names, company names, street names, account or customer details. Use `--keep` for
     a brand name that matters to the case (`--keep PayPal`), and `--also` for a lowercase
     letter-only code it didn't catch.

4. **Make the case.** Pick the token that is the code (or `none` if otpsieve wrongly found one):

   ```console
   $ otpsieve contribute message.eml --replace … --expect t3 --note "bank login code, missed after a promo footer"
   # original: no code; redacted: no code; status: known_miss
   {"body": "...", "expect": "731065", "id": "case-1a2b3c4d5e", "note": "...", "status": "known_miss", "subject": "..."}
   ```

   - **Check:** the redacted copy must behave like the original. Both lines should say the same
     thing (`no code` above). If they don't, the redaction changed something that matters; try
     `--keep` on the token that changed.

5. **Open a PR.** Append the JSON line to `cases/contributed.jsonl`.
   - `status: known_miss` means you are reporting a miss without a fix, which is welcome.
   - If you also change the extractor, the test flips to `status: pass`. Run the checks first:

   ```console
   $ PYTHONPATH=src python -m unittest discover -s tests
   $ PYTHONPATH=src:. python -m verify                    # synthetic harness: no new failures
   $ PYTHONPATH=src:. python conformance/build.py         # only if you changed the extractor; review the diff
   ```

Prefer to let an AI agent do the legwork? Give it [prompts/improve-with-your-mailbox.md](prompts/improve-with-your-mailbox.md).

## What a PR must never contain

- A real code, a real link, or a real email address, name or account number.
- A raw `.eml`, an `.mbox`, a screenshot, or output from anything other than `otpsieve contribute`.

If you notice one after the fact, close the PR and tell the maintainer, so the branch can be deleted.

## How contributed cases are reviewed (anti-poisoning)

Anyone can send a case, so a case only counts once a maintainer has checked it. Every PR that
touches `cases/` or the extractor is read by a person against these rules:

1. **The case must be realistic.** It must read like mail a real service sends. A case written to
   make a promo code, an order number or a phone number count as a code is rejected.
2. **It may not break the rest.** CI runs the unit tests, the synthetic harness (981 cases,
   about 10,000 metamorphic checks) and the conformance file. A fix that turns any existing "no
   code" case into a code, or changes another reference answer, needs a written reason.
3. **Prefer "no code" when unsure.** A case that asks otpsieve to return *more* (`expect: <code>`)
   needs more scrutiny than one that asks it to return *less*. A wrong code is worse than a missed one.
4. **Look for agreement.** A pattern is generalised once several unrelated contributors show it,
   not from one example.

Planned: contributor reputation, and checking new cases against an independent second opinion
(a shadow scorer trained on synthetic data) before a maintainer looks.
