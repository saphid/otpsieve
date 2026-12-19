# How otpsieve finds the code

There is no model and no network call. The extractor is about 70 regular expressions arranged as
passes. It returns as soon as a strict pass finds something, and it would rather return nothing
than a wrong code. Same email in, same answer out.

## 1. Clean the text

- **HTML to text.** Style, script and head blocks and comments are dropped; links become
  `text (https://…)`; tags become spaces. A single-pass scanner does this in linear time, so 50 KB
  of unclosed tags can't stall it.
- **Normalise.** Unicode NFKC (full-width digits become ASCII), then zero-width and control
  characters are removed. Senders pad mail with these, sometimes in the middle of a code.
- **Mask links and addresses.** Every URL and email address becomes `[URL]` / `[EMAIL]`, so a token
  inside `?token=AB12CD` or `user4821@…` can never be returned.
- **Defuse look-alike wording.**
  - In card receipts, "Authorization Code" is the bank's approval number.
  - In meeting invites, "Passcode" and "PIN" are for joining the call.

  Both are rewritten before any pass runs.

## 2. Does this read like auth mail?

A phrase check sets `auth_context`. It looks for wording such as "verification code", "one-time
password", "enter the following code", "verify your email", "sign in to", "2FA" or "security
dialog". Some passes only run in auth mail. Callers also get the flag, so they can tell "no code
here" from "this is a sign-in email but I couldn't read its code".

## 3. Anchored passes (high confidence)

These run over the subject, the body and the preview snippet:

| pass | catches |
|---|---|
| code after anchor | `Your verification code is 482913`, `Enter the following code: QHFKXWT`, `PIN=4829` |
| code before anchor | `482913 is your Google verification code`, `Use 4829137 as Microsoft account security code` |
| labelled | `G-482913`, and a bare `Code: 7F3K9Q` in auth mail |
| own line | a code alone on its line in auth mail, when the line above isn't "Account number:" |

## 4. Every candidate is checked twice

**Shape.**
- Accepted shapes:
  - 4–8 digits;
  - spaced or hyphenated digits (`482 913`);
  - prefixed (`FB-482913`);
  - uppercase alphanumeric 6–10 characters with at least one digit;
  - 5-character Steam Guard codes.
- Mixed-case codes (`QvZkmx`) count only straight after an anchor.
- 9–10 digits count only where the wording vouches for them (Instagram).
- Rejected outright:
  - block-listed technical tokens (`SHA256`, `WIN64`);
  - number-plus-unit tokens (`15MINS`, `500MB`);
  - product versions (`iPhone16`, `Office2024`);
  - well-known brand names.

**Context.** The text around the token rejects it when it:
- **follows a label:** order, invoice, account, customer, ticket, reference, tracking, booking, BSB,
  IBAN, session, request ID, support, ABN or licence number, "ending in";
- **looks like money, a phone number, a date or a time:** `$`, `#`, `+61`, `(02)`, `12/`, `10:`;
- **looks like an address:** a following street word;
- **has a unit after it:** `px`, `kg`, `am`, `GB`;
- **is a year:** 1990–2099, unless an anchor points straight at it;
- **sits near promo or booking wording** (voucher, discount, checkout, reservation, itinerary,
  check-in, rewards), unless real verification wording is also near.

## 5. Recall passes (only when nothing was found and the mail looks like auth mail)

- **Forward window.** After an anchor such as "enter the code below to finish signing in:", the
  next 140 characters are scanned. The first token that passes all the checks wins.
  - It skips labels (`for Windows11: …`), bracketed asides (`(valid for 15min)`) and tokens inside
    longer keys (`AB12C-DE34F-GH56J`).
  - Letter-only codes need stricter evidence:
    - a decoration fence (`*** pqowzmvt ***`);
    - the first token after the anchor, as long as it isn't a brand;
    - all caps right after "verification code:";
    - or the Steam / Humble Bundle templates.
- **Letter-only line.** A letter-only code on the line after "…code is:", or a body that is
  nothing but the code.
- **Sole number.** Exactly one distinct 6–8 digit number in an email whose subject says "code" or
  "verify your login", and that number isn't labelled (session, company or licence number).

## 6. Pick one

- Candidates are ranked by:
  1. confidence (anchored > recall > guess);
  2. shape (prefixed > spaced > numeric > alphanumeric > mixed > short > letters);
  3. where they were found (subject > body > snippet);
  4. position (earlier first).
- The same code found twice counts once.
- Codes are returned as typed: hyphens and spaces are removed from digit and uppercase codes, and
  letter-word codes keep theirs.

## 7. Bounded work

- **Linear regexes.** Every pattern is linear: no nested unbounded repetition, and possessive
  quantifiers where backtracking could explode.
- **Caps.** The forward pass looks at no more than 32 anchors, and each pass stops after 256
  code-shaped candidates.
- **Speed.** A 64 KB one-line body takes about 0.3 s, and so does any adversarial padding the
  tests throw at it.

## How it is kept honest

- **Unit tests** (`tests/`) cover real templates, rebuilt with invented values, and every bug the
  reviews found.
- **Synthetic harness** (`verify/`). 981 generated cases and about 10,000 metamorphic checks
  (re-render, add noise, change whitespace, swap the code). Every known failure is listed with its
  root cause, and CI fails on a new one.
- **Conformance file** (`conformance/cases.jsonl`). Every synthetic case, with the true answer and
  this implementation's answer, so a port in another language can prove it behaves the same.
- **Contributed cases** (`cases/contributed.jsonl`). Redacted real-world misses sent in by users;
  see [CONTRIBUTING.md](../CONTRIBUTING.md).
