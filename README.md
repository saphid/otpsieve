# otpsieve

Pull the one-time code out of an email: OTP, 2FA, verification, sign-in or confirmation code,
and optionally a magic sign-in link.

- **Deterministic.** Regex passes, no ML model and no LLM, so the same email always gives the same answer.
- **Dependency-free.** Standard library only; Python 3.11+.
- **Private.** It reads text you pass in and nothing else. No network, no mailbox access, nothing stored or logged.
- **Prefers no answer to a wrong one.** Promo, voucher, booking, order, account, phone, card-ending,
  year, price, brand-name and version tokens are rejected, even when they sit right next to "code".
- **Linear time.** Padded or broken HTML can't stall it. A 64 KB one-line body takes about 0.3 s.

Built for scripts and AI agents that must get through an email verification step without a
human copying the code.

```python
from otpsieve import extract

res = extract(subject="Your Acme sign-in code", body=html_or_text)
res.code          # '482913', or None
res.confidence    # 'high' | 'med' | 'low' | None
res.auth_context  # True if this reads like sign-in mail, even when no code was found
```

```console
$ otpsieve message.eml
{"code": "482913", "raw_code": "482913", "confidence": "high", "auth_context": true, "links": []}
$ otpsieve message.eml --raw          # code only; exit 1 if none
$ otpsieve --text --subject "Your code" < body.html
```

`extract_eml(raw_bytes)` reads a raw RFC 822 message and prefers the plain part, then HTML.
Pass `include_links=True` (or `--links`) to also get verified `https://` sign-in links.

## What it handles

- Digits (`482913`), spaced or hyphenated (`482 913`, `4829-1375`), prefixed (`G-482913`)
- Uppercase alphanumeric (`7F3K9Q`, `AB12-CD34`), letter-only (Humble Bundle `QHFKXWT`,
  Bluesky `ABCDE-FGHIJ`), mixed case (Notion `QvZkmx`), Steam Guard (`K7QX2`)
- 4-digit codes and Instagram's 10-digit codes, but only straight after the code wording
- Codes in the subject, the body, or flattened HTML where the code is glued to the next word
- Auth mail with unusual wording ("enter the following special access code into the security
  dialog", "use 4829137 as Microsoft account security code")

## Accuracy

There is no public email-OTP benchmark, so two measures are reported.

**Real mail (private).** 3,294 auth-related emails from one mailbox, 2005–2026:
- The extractor returns 684 codes.
- Every one was checked in a blind review that looked at the code's shape and the wording
  around it, never the code itself. No wrong code is known.
- 141 emails were confirmed to contain no code, and the extractor returns nothing for any of them.

A shadow scorer and a weekly audit of all recent mail keep looking for misses, and each fix
lands with a synthetic reproduction. None of that mail is in this repository.

**Synthetic (in this repo).** `python -m verify` builds 981 labelled cases (721 with a code,
260 hard negatives) from templates, code shapes and renderings. It then runs about 10,000
metamorphic checks: inject noise, re-render, change whitespace, swap the code.

| | precision | recall | false-positive rate on hard negatives |
|---|---|---|---|
| synthetic corpus | 99.2% | 92.1% | 1.5% |

Every known failure is listed with its root cause in `verify/known_failures.json`. The harness
fails CI if a new one appears, and a fix must remove its entry.

## Limits

- English wording. Other languages work only when the code sits next to an English-style label.
- It finds the code. It does not check the sender; filter senders before trusting a code.
- A letter-only code in running text is only taken after strong sign-in wording, so some are missed.

## Development

```console
$ PYTHONPATH=src python -m unittest discover -s tests
$ PYTHONPATH=src:. python -m verify            # synthetic harness + ratchet
$ PYTHONPATH=src:. python -m verify --explain ID
```

Found a miss or a wrong code? Open an issue with a **redacted** email: replace the code and any
personal details with invented values of the same shape (digits stay digits, letters stay letters).

## Licence

MIT
