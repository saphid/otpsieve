"""Find the one-time code (OTP, 2FA, verification, sign-in or confirmation code) in an email.

Deterministic and dependency-free: regex passes anchored on auth wording, then recall passes for
flattened HTML, letter-only and sole-number codes, with false-positive rejection for promo,
voucher, booking, order, account, phone, card-ending, year, price, brand and version tokens.
Every pass is linear-time on adversarial input. Nothing is stored or logged.
"""

from __future__ import annotations

import itertools
import re
import unicodedata
from collections.abc import Callable
from typing import Any

from ._html import html_to_text

__all__ = ["extract_otp_codes"]

_HIDDEN_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u061c]"
)
_LOOKS_LIKE_HTML_RE = re.compile(r"<(?:!doctype\s+html|html|head|body|table|div|p|br|span|a|style)\b", re.I)
_URL_MASK_RE = re.compile(r"(?:https?|ftp|mailto|javascript|data):[^\s<>\"')]+", re.I)
# Starts only where a run of address characters starts, and never gives the run back, so a long
# "ABCDE-ABCDE-..." with no "@" is one linear scan instead of a rescan from every hyphen.
_EMAIL_MASK_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]++@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# --- Strong auth email & anchor patterns ---

_NON_AUTH_MODIFIER_RE = re.compile(
    r"\b(?:zip|postal|post|area|promo|promotional|discount|coupon|voucher|referral|invite|gift|"
    r"country|currency|error|status|exit|http|tracking|order|invoice|receipt|booking|reservation|"
    r"flight|hotel|ticket|sort|bsb|swift|bic|iban|routing|branch|product|item|sku|stock|"
    r"color|colour|hex|qr|bar|source|dress|building|gate|door|locker|wifi|wi-fi|garage|alarm|"
    r"reason|result|response|correlation|event|trace)\b",
    re.I,
)

_EMAIL_AUTH_CONTEXT_RE = re.compile(
    r"\b(?:"
    r"(?:verification|security|login|log[- ]?in|sign[- ]?in|one[- ]?time|auth(?:entication)?|2fa|mfa|totp|otp|single[- ]use|temporary|temp)\s+(?:code|pin|passcode|token|password)"
    r"|confirmation\s+(?:code|pin|passcode)"
    r"|one[- ]?time\s+(?:password|passcode|code|pin|link|token)"
    r"|(?:enter|use)\s+(?:this|the|following|the\s+following)\s+(?:verification\s+|security\s+|confirmation\s+|login\s+|sign[- ]?in\s+|one[- ]?time\s+)?(?:code|pin|passcode)"
    r"|your\s+(?:verification\s+|security\s+|login\s+|log[- ]?in\s+|sign[- ]?in\s+|confirmation\s+|one[- ]?time\s+|temporary\s+|2fa\s+|mfa\s+|otp\s+)?(?:code|pin|otp|passcode)\s*(?:is|:|=)"
    r"|verify\s+your\s+(?:email|identity|account|login|sign[- ]?in|device)"
    r"|confirm\s+your\s+(?:email|account|login|sign[- ]?in|identity)"
    r"|(?:sign|log)\s+in\s+to\b"
    r"|(?:code|pin|passcode)\s+to\s+(?:verify|confirm)\b"
    r"|(?:authori[sz]ation|validation|activation|recovery|reset|temporary)\s+code"
    r"|magic\s+(?:sign[- ]?in\s+|login\s+)?link|finish\s+signing\s+in|your\s+secure\s+link"
    r"|special\s+access\s+code|(?:security|authori[sz]ation)\s+dialog"
    r"|(?:two[- ]factor|multi[- ]factor|2fa|mfa|passcode|otp)\b"
    r")",
    re.I,
)

_ANCHOR_BEFORE_PAT = (
    r"(?:"
    r"(?:verification|security|login|log[- ]?in|sign[- ]?in|one[- ]?time|auth(?:entication)?|2fa|mfa|totp|otp|single[- ]use|temporary|temp|confirmation)\s+(?:code|pin|passcode|otp|token)"
    r"|one[- ]?time\s+password"
    r"|(?:enter|use)\s+(?:this|the|following)\s+(?:[A-Za-z0-9._-]+\s+){0,2}?(?:code|pin|passcode|otp)"
    r"|your\s+(?:[A-Za-z0-9._-]+\s+){0,3}?(?:code|pin|passcode|otp)"
    r"|(?:passcode|pin\s+code|otp\s+code|\botp\b|\bpin\b)"
    r")"
)

_POST_ANCHOR_PAT = (
    r"(?:"
    r"(?:[A-Za-z0-9._-]+\s+){0,2}?"
    r"(?:verification|security|login|log[- ]?in|sign[- ]?in|one[- ]?time|auth(?:entication)?|2fa|mfa|totp|otp|single[- ]use|temporary|temp|confirmation)\s+(?:code|pin|passcode|otp|token)"
    r"|(?:[A-Za-z0-9._-]+\s+){0,3}?(?:passcode|one[- ]?time\s+password|\botp\b|\bpin\b|\bcode\b)"
    r")"
)

# Code token body (matched case-sensitively for alphanumeric, digit patterns for numeric).
_CODE_TOKEN_PAT = (
    r"(?:"
    r"[A-Z]{1,2}-\d{4,8}"
    r"|\d{4}[- ]\d{4}"
    r"|\d{3}[- ]\d{4}"
    r"|\d{4}[- ]\d{3}"
    r"|\d{3}[- ]\d{3}"
    r"|\d{2}[- ]\d{2}[- ]\d{2}"
    r"|\d(?: \d){5,7}"
    r"|\d{4,8}"
    r"|[A-Z0-9]{2,5}-[A-Z0-9]{2,5}"
    r"|[A-Z0-9]{6,10}"
    r")"
)

# One more segment of a longer key follows ("AB12C-DE34F-GH56J", "AB12CD.EF34GH.IJ56KL"): never slice it.
_KEY_SEGMENT_AHEAD = r"-[A-Za-z0-9]|\.(?:[A-Z0-9]{2,16}|[A-Za-z]{0,15}\d[A-Za-z0-9]{0,15})[.-][A-Za-z0-9]"

_ANCHOR_BEFORE_RE = re.compile(
    rf"(?P<anchor>\b{_ANCHOR_BEFORE_PAT}\b)"
    rf"(?P<mid>(?:\s+(?:for|to)\s+[A-Za-z0-9._-]+(?:\s+[A-Za-z0-9._-]+){{0,3}})?"
    rf"(?:\s+below)?"
    rf"(?:\s+(?:is|are))?"
    rf"(?:\s*[:=\-—–])?"
    rf"(?:(?:[ \t]*\n[ \t]*){{1,2}}|[ \t]+)"
    rf"[*_`\"'\[\(]{{0,2}})"
    rf"(?P<token>{_CODE_TOKEN_PAT})"
    rf"(?![A-Za-z0-9]|{_KEY_SEGMENT_AHEAD})",
    re.I,
)

# Also catch compact colon/equals without space (e.g. "Verification code:482910" or "PIN=4829").
_ANCHOR_COMPACT_RE = re.compile(
    rf"(?P<anchor>\b{_ANCHOR_BEFORE_PAT}\b)"
    rf"(?P<mid>\s*[:=]\s*[*_`\"'\[\(]{{0,2}})"
    rf"(?P<token>{_CODE_TOKEN_PAT})"
    rf"(?![A-Za-z0-9]|{_KEY_SEGMENT_AHEAD})",
    re.I,
)

# Match-ID code straight after a named anchor ("Verification code: Q2468-135790"). A regex of its
# own, so no other pattern ever matches the shape: added to a shared pattern, it made those
# patterns swallow a real code next to a match-ID shaped number, reject the lot and skip the code.
# The gap follows _ANCHOR_BEFORE_RE and _ANCHOR_COMPACT_RE (whitespace, or ":"/"=" without), but
# with no "for <words>" clause and a case-sensitive letter, for the same reason.
_ANCHOR_MATCH_ID_RE = re.compile(
    rf"(?P<anchor>\b{_ANCHOR_BEFORE_PAT}\b)"
    rf"(?P<mid>(?:\s+below)?(?:\s+(?:is|are))?"
    rf"(?:(?:\s*[:=\-—–])?(?:(?:[ \t]*\n){{1,2}}[ \t]*|[ \t]+)|\s*[:=]\s*)"
    rf"[*_`\"'\[\(]{{0,2}})"
    rf"(?P<token>(?-i:[A-Z])?\d{{4}}-\d{{6}})"
    rf"(?![A-Za-z0-9]|{_KEY_SEGMENT_AHEAD})",
    re.I,
)

_CODE_BEFORE_ANCHOR_RE = re.compile(
    rf"(?<![A-Za-z0-9#$€£¥+./-])"
    rf"(?P<token>{_CODE_TOKEN_PAT})"
    rf"[*_`\"'\]\)]?"
    rf"(?P<mid>[ \t]+(?:is[ \t]+(?:your|the)[ \t]+|[-–—:][ \t]*(?:(?:your|the)[ \t]+)?))"
    rf"(?P<anchor>{_POST_ANCHOR_PAT}\b)",
    re.I,
)

# "Use 4829137 as Microsoft account security code": only after use/enter and only for a named
# sign-in code, so "enter 2025 as the tax code" and "never use 1234 as your PIN" stay out.
_USE_CODE_AS_ANCHOR_RE = re.compile(
    rf"\b(?:use|enter)[ \t]+(?P<token>{_CODE_TOKEN_PAT})[ \t]+as[ \t]+(?:your[ \t]+)?"
    rf"(?:[A-Za-z0-9._-]+[ \t]+){{0,2}}?"
    rf"(?:verification|security|login|log[- ]?in|sign[- ]?in|one[- ]?time|auth(?:entication)?|2fa|mfa)[ \t]+code\b",
    re.I,
)
_NEGATION_BEFORE_RE = re.compile(
    r"\b(?:never|not|cannot|avoid|do\s+not|should\s+not|must\s+not|\w+n['\u2019]?t)\b[^.!?\n]*$", re.I
)
# "Never use PIN 1234 for your card", "don't choose 0000 as a passcode": advice, not a code.
_NEGATED_USE_BEFORE_ANCHOR_RE = re.compile(
    r"\b(?:never|cannot|avoid|do\s+not|should\s+not|\w+n['\u2019]?t)\s+(?:use|choose|pick|set)\s+(?:\w+\s+){0,2}$", re.I
)
_GOOGLE_PREFIXED_RE = re.compile(r"(?<![A-Za-z0-9#$€£¥+./-])(?P<token>G-\d{6})(?![A-Za-z0-9])")

_BARE_CODE_LABEL_RE = re.compile(
    rf"(?P<anchor>\bcode\b)(?P<mid>\s*[:=]\s*[*_`\"'\[\(]{{0,2}})(?P<token>{_CODE_TOKEN_PAT})(?![A-Za-z0-9]|{_KEY_SEGMENT_AHEAD})",
    re.I,
)

_STANDALONE_CODE_RE = re.compile(rf"^(?P<token>{_CODE_TOKEN_PAT})$")

# --- False-positive rejection patterns ---

_NEGATIVE_PREFIX_RE = re.compile(
    r"(?:"
    r"[$€£¥]"
    r"|#"
    r"|0x"
    r"|\b(?:usd|aud|eur|gbp|cad|nzd|total|amount|balance|price|cost|subtotal|paid|due)\s*[:$]?"
    r"|\b(?:order|invoice|inv|receipt|bill|statement|account|acct|customer|member|case|ticket|"
    r"claim|policy|reference|ref|tracking|shipment|parcel|booking|reservation|flight|hotel|"
    r"promo|promotional|discount|coupon|voucher|referral|area|country|error|status|exit|http|"
    r"sort|bsb|swift|bic|iban|routing|branch|product|item|sku|reason|result|support|(?<!this )session|confirmation\s+(?:number|no\.?|#))\s*"
    r"(?:code|number|no\.?|num\.?|id|#)?\s*[:=#-]?"
    r"|\b(?:tel|phone|telephone|mobile|cell|fax|call|dial|ext|extension|sms)\s*[:#.]?\s*(?:\+?\d[\d\s()-]{0,6})?"
    r"|\b(?:zip|postcode|postal\s+code|po\s+box|p\.o\.\s+box|suite|ste\.?|apt\.?|unit|level|floor|bldg|building)\s*#?"
    r"|\b(?:color|colour|background|background-color|fill|stroke|border)\s*[:=]\s*#?"
    r"|\b(?:copyright|since|year|est\.?)\s*"
    r"|\bending(?:\s+in)?\s*:?\s*"
    # "Request ID: ...", "Correlation ID: ...", "sent ... to your number: ..." (but not "for this session: 482913")
    r"|\b[a-z]+\s+id\s*[:=#]\s*"
    r"|\b(?:session|request|trace|correlation|event|transaction)\s*(?:id|#|no\.?|number)\s*[:=#-]?"
    r"|\b(?:to|at|on)\s+(?:your\s+)?(?:phone\s+|mobile\s+)?number\s*[:=#-]?"
    r"|\b(?:afsl|abn|acn|arbn|licen[cs]e)(?:\s+(?:no\.?|number|num\.?|#))?\s*[:=#-]?"
    r"|©\s*"
    r"|\(c\)\s*"
    r"|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec|"
    r"january|february|march|april|june|july|august|september|october|november|december)\s+\d{0,2},?"
    r")\s*$",
    re.I,
)

_STATE_ABBREV_PREFIX_RE = re.compile(
    r"\b(?:AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC|NSW|VIC|QLD|ACT|SA|NT|TAS)\s+$"
)

_PHONE_LEFT_RE = re.compile(r"(?:\+\d{1,3}[\s.-]*|\(\d{2,4}\)\s*|\b\d{1,4}[- .])$")
_DATE_OR_TIME_LEFT_RE = re.compile(r"\d[:/\-]$")
_NEGATIVE_SUFFIX_RE = re.compile(
    r"^(?:"
    r"\.\d"
    r"|:\d"
    r"|/\d"
    r"|%"
    r"|[- .]\d{2,4}\b"
    r"|\s*(?:am|pm|a\.m\.|p\.m\.|utc|gmt|est|edt|pst|pdt|aest|aedt|cst|mst)\b"
    r"|\s*(?:usd|aud|eur|gbp|cad|dollars?|cents?)\b"
    r"|\s*(?:px|em|rem|pt|ms|mb|gb|kb|kg|lb|km|mi)\b"
    r"|\s+(?:[A-Z][a-z]+\s+){0,2}(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Drive|Dr\.?|Lane|Ln\.?|Way|Court|Ct\.?|Place|Pl\.?|Parkway|Pkwy\.?|Terrace|Tce\.?|Crescent|Cres\.?|Highway|Hwy\.?)\b"
    r")",
    re.I,
)

_PREV_LINE_CODE_INSTRUCTION_RE = re.compile(
    r"\b(?:(?:enter|use|type|copy|paste)\s+(?:this|the|following|your)\s+(?:\w+\s+)?(?:code|pin|passcode)|"
    r"(?:verification|security|sign[- ]?in|log[- ]?in|one[- ]?time|confirmation)\s+(?:code|pin|passcode))\b",
    re.I,
)
_INSTRUCTION_ANCHOR_RE = re.compile(r"(?i)(?:enter(?:ing)?|use|type|copy|paste|input)\s")
_PREV_LINE_NEGATIVE_RE = re.compile(
    r"\b(?:order|invoice|receipt|total|amount|balance|price|phone|tel|telephone|mobile|fax|"
    r"copyright|address|zip|postcode|postal|account|bsb|routing|reference|tracking|booking|"
    r"flight|hotel|promo|discount|coupon|subtotal)\b",
    re.I,
)

_DISALLOWED_PREFIXES: frozenset[str] = frozenset({
    "PO", "IN", "OR", "ID", "NO", "US", "AU", "UK", "CA", "EU", "NY", "TX", "PR", "MR",
})

_ALNUM_BLOCKLIST: frozenset[str] = frozenset({
    "SHA256", "SHA512", "SHA384", "UTF8", "UTF16", "BASE64", "OAUTH2", "HTTP200", "HTTP404",
    "HTTP500", "TLS12", "TLS13", "IPV4", "IPV6", "RFC822", "RFC5322", "ISO8601", "PKCS12",
    "COVID19", "HTML5", "ES2020", "ES2022", "ES2024", "ES2025", "ES2026", "X509", "AES256",
    "AES128", "HMAC256", "WIN32", "WIN64", "AMD64", "ARM64", "X86_64",
})

# --- Magic link patterns ---

_HTTPS_URL_RE = re.compile(r"https://[^\s<>\"'\)\]]+", re.I)
_LINK_STATIC_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|ico|css|js|woff2?|ttf|eot|pdf|mp4|mp3)(?:$|[?#])",
    re.I,
)
_LINK_EXCLUDE_RE = re.compile(
    r"(?:unsubscribe|opt[-_]?out|privacy|terms|legal|/help\b|/support\b|/contact\b|/about\b|"
    r"preferences|manage[-_]?notifications|report[-_]?abuse|phishing|not[-_]?me|didnt[-_]?request|"
    r"revoke|cancel[-_]?request|facebook\.com|instagram\.com|youtube\.com|tiktok\.com)",
    re.I,
)
_LINK_AUTH_SIGNAL_RE = re.compile(
    r"(?:verify|verification|confirm|confirmation|login|log[-_]?in|signin|sign[-_]?in|magic|"
    r"auth|authenticate|oauth|sso|token=|code=|otp=|ticket=|challenge|activate|validate|"
    r"redeem|passwordless|one[-_]?time|email[-_]?link|finish[-_]?sign|callback|session)",
    re.I,
)
_LINK_CONTEXT_ANCHOR_RE = re.compile(
    r"(?:magic\s+(?:sign[- ]?in\s+|login\s+)?link|"
    r"(?:sign[- ]?in|login|log[- ]in|secure|verification|confirmation)\s+link|"
    r"finish\s+signing\s+in|"
    r"verify\s+your\s+(?:email|account|identity|login)|"
    r"confirm\s+your\s+(?:email|account|login|sign[- ]?in)|"
    r"click\s+(?:here|below|the\s+(?:button|link))\s+to\s+(?:sign[- ]?in|log[- ]?in|verify|confirm))",
    re.I,
)


# --- Forward-window pass (flattened HTML: "Enter the code below to ...: 123456") ---

_FWD_ANCHOR_RE = re.compile(
    r"\b(?:"
    r"(?:verification|security|login|log[- ]?in|sign[- ]?in|access|authentication|authori[sz]ation|"
    r"confirmation|validation|activation|one[- ]?time|temporary|reset|recovery|unique)\s+code"
    r"|one[- ]?time\s+password(?:\s*\(otp\))?"
    r"|otp"
    r"|(?:enter(?:ing)?|use|copy|paste|type|input)\s+(?:(?:this|the|following|below)\s+){0,2}(?-i:[a-z0-9][\w-]*\s+){0,2}?(?:code|otp|passcode|pin)"
    r"|following\s+is\s+the\s+code"
    r"|(?:steam\s+)?guard\s+code"
    r")\b",
    re.I,
)
# Conference dial-ins, meeting passcodes and marketing codes are never auth codes.
_FWD_NEGATIVE_CONTEXT_RE = re.compile(
    r"\b(?:dial[- ]?in|call[- ]in|conference|meeting|webinar|zoom|teams|promo(?:tional)?|discount|voucher|coupon|"
    r"referral|gift|redeem|checkout|% ?off|sale|offer)\b",
    re.I,
)
_FWD_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9#$€£¥+/@-])(?<![A-Za-z0-9]_)(?<!\d\.)"  # no slices of key_like_blobs; "_482913_" is fine
    r"(?P<token>\d{4,8}(?=[A-Z][a-z])"  # digits glued to the next word by HTML flattening
    r"|(?:\d(?: \d){5,7}|\d{3}[- ]\d{3,4}|\d{4}[- ]\d{3,4}"
    r"|[A-Za-z0-9]{2,5}-[A-Za-z0-9]{2,5}|[A-Za-z0-9]{5,10}|\d{4})"
    r"(?![A-Za-z0-9@/%-]|_[A-Za-z0-9]|\.(?:[A-Z0-9]{2,16}|[A-Za-z]{0,15}\d[A-Za-z0-9]{0,15})[.-][A-Za-z0-9]))"
)
_FWD_WINDOW = 140
# Real mail yields a few dozen code-shaped tokens; padded mail ("2024\n" x 10000) would put every
# one through the context checks, so each pass stops once this many have been tried.
_MAX_CODE_ATTEMPTS = 256
_DIRECT_COLON_LEAD_RE = re.compile(
    r"\s*(?:below\s+)?(?:(?:in|on|into)\s+(?:the\s+|your\s+)?(?:[\w-]+\s+){0,2}?"
    r"(?:app|page|browser|dialog|field|box|form|screen|window|website|site)\s*"
    r"|to\s+(?:verify|confirm)\s+your\s+(?:email|account|identity)(?:\s+address)?\s*)?:\s*",
    re.I,
)
# Recall passes only run on mail whose subject reads like an auth email and not like marketing.
_FALLBACK_SUBJECT_RE = re.compile(
    r"\b(?:verif\w*|code|passcode|otp|one[- ]?time|sign[- ]?in|log[- ]?in|login|authenticat\w*|security|"
    r"confirm\w*|password|2fa|two[- ](?:step|factor)|validat\w*|recovery|access\s+from|new\s+(?:\w+\s+){0,3}(?:device|computer|browser))\b",
    re.I,
)
_FALLBACK_SUBJECT_NEG_RE = re.compile(
    r"(?:%|\b(?:off|sale|voucher|discount|promo|deals?|birthday|free|newsletter|webinar|statement|learn)\b)", re.I
)
_SOLE_NUMERIC_SUBJECT_RE = re.compile(
    r"\b(?:code|passcode|otp|pin|one[- ]?time|verify\s+your\s+(?:\w+\s+)?log[- ]?in)\b", re.I
)
# The sole-number pass guesses; these say the number is something else or the mail has no live code.
_SOLE_NUMERIC_SUBJECT_NEG_RE = re.compile(r"\b(?:was|has\s+been)\s+used\b|\bexpired\b|\bdigest\b|\bnewsletter\b", re.I)
_SOLE_NUMERIC_LABEL_RE = re.compile(
    r"\b(?:session|company|registration|licen[cs]e|abn|acn|id|number|no\.?|ref(?:erence)?)\s*[:#]?\s*$", re.I
)
_SOLE_NUMERIC_COUNT_RE = re.compile(r"\s+(?:[a-z]+\s+)?(?:accounts|users|people|customers|members|times|codes)\b", re.I)
_SOLE_NUMERIC_RE = re.compile(r"(?<![A-Za-z0-9#$€£¥+/.:,@-])\d{6,8}(?![A-Za-z0-9/%:@]|[.,]\d)")
_LETTER_CODE_RE = re.compile(r"[A-Za-z]{6,10}|[A-Za-z]{2,8}(?:-[A-Za-z]{2,8}){2,4}")
_COLON_ANCHOR_END_RE = re.compile(r"\b(?:code|passcode|otp|pin)(?:\s+is)?\s*:[\s:*_=~-]*$", re.I)
_PAYMENT_RECEIPT_RE = re.compile(
    r"\b(?:credit\s+card|card\s+(?:number|type)|transaction\s+(?:id|date|amount|type)|amount(?:\s+(?:paid|charged))?\s*:|"
    r"total(?:\s+(?:paid|charged))?\s*:|tax\s*:|receipt|invoice)",
    re.I,
)
_MEETING_INVITE_RE = re.compile(
    r"\b(?:meeting\s+(?:id|link|number)|join\s+(?:zoom|teams|the\s+meeting|meeting|webinar|by\s+phone)|"
    r"webinar|conference\s+id|dial[- ]in|one\s+tap\s+mobile|microsoft\s+teams|google\s+meet|"
    r"zoom\s+meeting)\b|^[ \t]*(?:invitation|updated[ \t]+invitation)[ \t]*:",
    re.I | re.M,
)
_MEETING_PASSCODE_RE = re.compile(r"\b(?:pass(?:code|word)|pin)\b", re.I)
_PROMO_OR_BOOKING_NEAR_RE = re.compile(
    r"\b(?:promo(?:tion(?:al)?)?|discount|voucher|coupon|gift\s*card|% ?off|checkout|cart|shop(?:ping)?|"
    r"free\s+shipping|store\s+credit|referral|refer\s+a\s+friend|share\s+your\s+code|redeem|offer|sale|"
    r"reservation|booking|itinerary|flight|check[- ]?in|guest|your\s+stay|trip|key\s*card|card\s+pin|lockbox|"
    r"hotel|boarding\s+pass|rewards?|loyalty)\b"
    r"|%\s*off",
    re.I,
)
_STRONG_AUTH_NEAR_RE = re.compile(
    r"\b(?:verif(?:y|ication)|log[\s-]{0,3}in|sign[\s-]{0,3}in|one[- ]?time|authenticat\w*|2fa|two[- ]factor|"
    r"multi[- ]factor|otp|passcode|confirm\s+(?:your|this)\s+(?:\w+\s+)?(?:email|account|identity)|activat\w*|"
    r"reset\s+your\s+password|new\s+(?:device|computer|browser)|security\s+code|access\s+your\s+account|"
    r"steam\s+guard)\b",
    re.I,
)
# Someone getting into the account, not "confirm your email" (marketing sign-ups say that too).
_ACCOUNT_ACCESS_NEAR_RE = re.compile(
    r"\b(?:reset\s+your\s+password|trying\s+to\s+(?:access|log[\s-]?in|sign[\s-]?in)|log[\s-]{0,3}in|sign[\s-]{0,3}in)\b",
    re.I,
)
# Letter-only codes after these anchors are login codes ("copy the verification code into your browser: X").
_STRONG_FWD_ANCHOR_RE = re.compile(
    r"\b(?:verification|security|login|log[- ]?in|sign[- ]?in|authentication|authori[sz]ation|validation|"
    r"activation|one[- ]?time|temporary|reset|recovery)\s+code\b",
    re.I,
)
# Only these outweigh booking/voucher words nearby; "Sign in to view your booking" does not.
_PROMO_OVERRIDE_RE = re.compile(
    r"\b(?:verif(?:y|ication)|one[- ]?time|otp|passcode|2fa|two[- ]factor|multi[- ]factor|authenticat\w*|"
    r"security\s+code|(?:log[- ]?in|sign[- ]?in)\s+code|steam\s+guard|reset\s+your\s+password)\b",
    re.I,
)
_PROMO_CODE_SUBJECT_RE = re.compile(
    r"\b(?:promo(?:tion(?:al)?)?|discount|coupon|voucher|referral|gift(?:\s*card)?)\s+code\b", re.I
)
_PAYMENT_AUTH_CODE_RE = re.compile(r"\bauthori[sz]ation\s+code\b", re.I)
_DECORATION_LINE_RE = re.compile(r"^[*_=~#.-]+$")


def _normalize_text(raw: str) -> str:
    text = str(raw or "")
    if _LOOKS_LIKE_HTML_RE.search(text):
        text = html_to_text(text)
    text = unicodedata.normalize("NFKC", text)
    text = _HIDDEN_CTRL_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text


def _mask_urls_and_emails(text: str) -> str:
    masked = _URL_MASK_RE.sub(" [URL] ", text)
    masked = _EMAIL_MASK_RE.sub(" [EMAIL] ", masked)
    return masked


# A number with a unit glued on ("15MINS", "24hours", "10AM", "500MB") is never a code.
_NUMBER_UNIT_RE = re.compile(
    r"\d+(?:mins?|minutes?|hrs?|hours?|secs?|seconds?|days?|wks|weeks?|months?|yrs|years?|am|pm|gb|mb|kb|tb)", re.I
)
# Six or more characters leave room for a random code ending in two letters ("3020MO", "4821PM"), so
# longer tokens only drop whole unit words.
_NUMBER_LONG_UNIT_RE = re.compile(r"\d+(?:mins|minutes?|hrs|hours?|secs|seconds?|days?|wks|weeks?|months?|yrs|years?)", re.I)
# A product and version in running text ("your iPhone16", "Office2024", "WINDOWS11").
_PRODUCT_VERSION_RE = re.compile(
    r"(?:iphone|ipad|ipados|macos|osx|ios|windows|win|office|ubuntu|debian|fedora|android|galaxys?|pixel|xbox|"
    r"playstation|ps|chrome|chromeos|firefox|safari|edge|surface|kindle|outlook|excel|java|python|node)\d{1,4}",
    re.I,
)


_KNOWN_BRANDS: frozenset[str] = frozenset({
    "paypal", "github", "gitlab", "icloud", "iphone", "chatgpt", "openai", "linkedin", "youtube", "whatsapp",
    "facebook", "dropbox", "docusign", "hubspot", "mailchimp", "wordpress", "playstation", "tiktok", "airbnb",
    "mcafee", "cloudflare", "bitbucket", "soundcloud", "evernote", "myob", "xbox", "macbook", "ipad",
})


def _looks_like_brand(tok: str) -> bool:
    """CamelCase built from pronounceable parts (PayPal, GitHub, OpenAI), unlike a random code (QvZkmx)."""
    parts = re.findall(r"[A-Z][a-z]*|[a-z]+", tok)
    return len(parts) <= 3 and all(len(p) >= 2 and re.search(r"[aeiouyAEIOUY]", p) for p in parts) or bool(
        re.fullmatch(r"(?:[A-Z][a-z]+)+[A-Z]{2,}"  # ChatGPT, OpenAI
                     r"|[a-z][A-Z][a-z]*[aeiouy][a-z]*"  # iCloud, eBay
                     r"|Mc[A-Z][a-z]+", tok)  # McAfee
    )


def _classify_token(
    raw_token: str,
    *,
    allow_generic_prefix: bool,
    allow_mixed_case: bool = False,
    allow_long_numeric: bool = False,
    allow_match_id: bool = False,
) -> tuple[str, str] | None:
    """Validate and normalize a candidate code token. Returns (normalized_code, kind) or None."""
    tok = raw_token.strip()
    if not tok:
        return None

    # 1. Prefixed code (e.g. G-123456, FB-482910)
    m_pref = re.fullmatch(r"([A-Z]{1,2})-(\d{4,8})", tok)
    if m_pref:
        prefix, digits = m_pref.group(1), m_pref.group(2)
        if prefix in _DISALLOWED_PREFIXES and not allow_generic_prefix:
            return None
        return digits, "prefixed"

    # 1b. Match-ID prefixed code ("Q2468-135790"): the sign-in page shows the ID, the user types
    # the six digits. Only straight after a named code anchor ("verification code:"). After a bare
    # "Company code:" label, or before an anchor, it is an account, order or phone number.
    m_match_id = re.fullmatch(r"[A-Z]?\d{4}-(\d{6})", tok)
    if m_match_id:
        return (m_match_id.group(1), "match_id") if allow_match_id else None

    # 2. Spaced or hyphenated 6-8 digit code
    if re.fullmatch(r"\d{4}[- ]\d{4}|\d{3}[- ]\d{4}|\d{4}[- ]\d{3}|\d{3}[- ]\d{3}|\d{2}[- ]\d{2}[- ]\d{2}|\d(?: \d){5,7}", tok):
        digits = re.sub(r"[- ]", "", tok)
        if 6 <= len(digits) <= 8:
            return digits, "spaced_numeric"
        return None

    # 3. Plain 4-8 digit numeric code
    if re.fullmatch(r"\d{4,8}", tok):
        return tok, "numeric"
    # 3b. 9-10 digits (Instagram) only where the caller vouches for it. A leading 0 is a phone number.
    if allow_long_numeric and re.fullmatch(r"[1-9]\d{8,9}", tok):
        return tok, "numeric"

    # 4. Uppercase alphanumeric 6-10 char code (optional single internal hyphen), must have >=1 digit AND >=1 uppercase letter
    if re.fullmatch(r"[A-Z0-9]{2,5}-[A-Z0-9]{2,5}|[A-Z0-9]{6,10}", tok):
        # Strictly uppercase in source text (already checked by regex without re.I!)
        norm = tok.replace("-", "")
        if not (6 <= len(norm) <= 10):
            return None
        if not (any(ch.isdigit() for ch in norm) and any("A" <= ch <= "Z" for ch in norm)):
            return None
        if norm in _ALNUM_BLOCKLIST or _NUMBER_LONG_UNIT_RE.fullmatch(norm) or _PRODUCT_VERSION_RE.fullmatch(norm):
            return None
        return norm, "alphanumeric"

    # 5a. Short 5-char codes (Steam Guard) only from a direct anchor: >=1 digit and >=1 letter.
    if allow_generic_prefix and re.fullmatch(r"[A-Za-z0-9]{5}", tok):
        if (
            any(ch.isdigit() for ch in tok)
            and any(ch.isalpha() for ch in tok)
            and tok.isupper()
            and tok not in _ALNUM_BLOCKLIST
            and not _NUMBER_UNIT_RE.fullmatch(tok)  # 15MIN, 24HRS
        ):
            return tok, "alphanumeric_short"
        return None

    # 5. Lower/mixed-case alphanumeric 6-10 char code (e.g. Notion), only from anchored or
    # standalone-line auth contexts. Needs >=1 digit and >=1 letter so plain words never match.
    # Case is preserved because such codes may be case-sensitive.
    if allow_mixed_case and re.fullmatch(r"[A-Za-z0-9]{6,10}", tok):
        if not (any(ch.isdigit() for ch in tok) and any(ch.isalpha() for ch in tok)):
            return None
        if tok.upper() in _ALNUM_BLOCKLIST:
            return None
        if re.fullmatch(r"\d{1,2}[A-Z][a-z]{3,}", tok):  # brand names: 1Password, 7Eleven
            return None
        if _NUMBER_LONG_UNIT_RE.fullmatch(tok) or _PRODUCT_VERSION_RE.fullmatch(tok):  # 15mins, iPhone16
            return None
        if re.fullmatch(r"[A-Z][a-z]{3,}\d{1,3}", tok):  # a word with a version: Windows11, Office365
            return None
        return tok, "alphanumeric_mixed"

    return None


def _is_false_positive_context(
    text: str,
    start: int,
    end: int,
    normalized_code: str,
    kind: str,
    *,
    directly_anchored: bool,
) -> bool:
    left = text[max(0, start - 56):start]
    right = text[end:min(len(text), end + 40)]

    # Reject adjacent alphanumeric/currency/hash/url-like chars immediately before token
    if start > 0:
        prev_ch = text[start - 1]
        if prev_ch in "#$€£¥+/" or prev_ch.isalnum():
            return True
        # Middle of "AB12CD.EF34GH.IJ56KL" (but "...log-in code.482913Please" from flattened HTML is fine).
        if prev_ch == "." and start > 1 and text[start - 2].isalnum() and (
            re.match(r"[.-][A-Za-z0-9]", text[end:end + 2])
            or re.search(r"(?<![A-Za-z0-9])[A-Za-z0-9]{2,16}[.-][A-Za-z0-9]{2,16}\.$", text[max(0, start - 36):start])
        ):
            return True

    if _DATE_OR_TIME_LEFT_RE.search(left):
        return True
    neg_prefix = _NEGATIVE_PREFIX_RE.search(left)
    if neg_prefix:
        # "Enter the code below to finish creating your account:\n\n482913": "your account:" ends a
        # sentence, it is not an "Account number" label. Only that form yields to a code instruction.
        label = neg_prefix.group(0)
        sentence_account = re.match(r"(?i)\s*(?:account|acct)\s*:?\s*$", label) and re.search(
            r"(?i)\byour\s+(?:\w+\s+)?account\s*:?\s*$", left
        )
        wider = text[max(0, start - 160):start]
        if not (sentence_account and _PREV_LINE_CODE_INSTRUCTION_RE.search(wider)):
            return True
    if _STATE_ABBREV_PREFIX_RE.search(left):
        return True
    if _PHONE_LEFT_RE.search(left):
        return True
    if _NEGATIVE_SUFFIX_RE.search(right):
        return True

    # Promo/voucher and booking codes use the same "enter the code" / "Confirmation code:" / "PIN:"
    # wording as login codes. Near the token, those words without any sign-in wording mean
    # it is not a login code.
    near = text[max(0, start - 200):min(len(text), end + 200)]
    if (_PROMO_OR_BOOKING_NEAR_RE.search(near)) and not _PROMO_OVERRIDE_RE.search(near):
        return True

    # Year 1990-2099 without direct auth code anchor is always rejected.
    if kind == "numeric" and len(normalized_code) == 4:
        val = int(normalized_code)
        if 1990 <= val <= 2099 and not directly_anchored:
            return True

    # Spaced/hyphenated 7-digit pattern like 555-1234 is high-risk phone number unless directly anchored
    if kind == "spaced_numeric" and len(normalized_code) == 7 and not directly_anchored:
        return True

    return False


def _extract_magic_links(texts: tuple[str, ...]) -> list[str]:
    links: list[str] = []
    seen: set[str] = set()
    for text in texts:
        if not text:
            continue
        for m in _HTTPS_URL_RE.finditer(text):
            raw_url = m.group(0).rstrip(".,;:!?)'\"]>")
            if not raw_url.lower().startswith("https://"):
                continue
            if len(raw_url) < 12 or _LINK_STATIC_EXT_RE.search(raw_url) or _LINK_EXCLUDE_RE.search(raw_url):
                continue
            before = text[max(0, m.start() - 160):m.start()]
            if _LINK_AUTH_SIGNAL_RE.search(raw_url) or _LINK_CONTEXT_ANCHOR_RE.search(before):
                if raw_url not in seen:
                    seen.add(raw_url)
                    links.append(raw_url)
                    if len(links) >= 5:
                        return links
    return links


def _fallback_passes(
    masked_subject: str,
    masked_body: str,
    *,
    add_cand: Callable[..., None],
    candidates: list[dict[str, Any]],
) -> None:
    """Recall passes for auth mail that the anchored passes missed (run only when nothing was found).

    Order: forward window after a strong anchor, letter-only code lines, then a sole 6-8 digit
    number. Each pass returns on its first hit, so a looser pass never overrides a stricter one.
    """

    if _FALLBACK_SUBJECT_NEG_RE.search(masked_subject):
        return
    # Without an auth word in the subject ("Complete your registration") only the forward window
    # runs, only after an explicit "enter/use the code" instruction, and only for codes with a digit.
    weak_subject = not _FALLBACK_SUBJECT_RE.search(masked_subject)

    def letters(tok: str) -> None:
        # An uppercase ABCDE-FGHIJ code is typed without its hyphen; word codes keep theirs.
        code = tok.replace("-", "") if re.fullmatch(r"[A-Z]{3,6}-[A-Z]{3,6}", tok) else tok
        candidates.append({"code": code, "raw_code": tok, "confidence": "med", "source": "body", "kind": "letters"})

    # Pass 5: forward window. Subject and body are joined so "...login code" in the subject
    # reaches a code at the very start of the body. The first acceptable token wins; tokens that
    # only qualify the code ("page for Windows11: ...", "(valid for 15min)") are skipped.
    joined = f"{masked_subject}\n{masked_body}" if masked_subject else masked_body
    steam_mail = bool(re.search(r"(?i)\bsteam\s+(?:guard|client)\b", joined))
    # Real mail has a handful of anchors; capping them bounds the per-token checks on padded input.
    for m in itertools.islice(_FWD_ANCHOR_RE.finditer(joined), 32):
        if weak_subject and not _INSTRUCTION_ANCHOR_RE.match(m.group(0)):
            continue
        pre = joined[max(0, m.start() - 120):m.start()]
        if (
            _FWD_NEGATIVE_CONTEXT_RE.search(pre)
            or _FWD_NEGATIVE_CONTEXT_RE.search(m.group(0))
            or _NON_AUTH_MODIFIER_RE.search(pre[-24:] + " " + m.group(0))
        ):
            continue
        window = joined[m.end():m.end() + _FWD_WINDOW]
        anchor = m.group(0)
        # Wording around the anchor and its whole window, checked once per anchor rather than per token.
        near = joined[max(0, m.start() - 200):m.end() + _FWD_WINDOW + 200]
        any_promo = bool(_PROMO_OR_BOOKING_NEAR_RE.search(near))
        promo = any_promo and not _PROMO_OVERRIDE_RE.search(near)
        strong_near = bool(_STRONG_AUTH_NEAR_RE.search(near))
        access_near = bool(_ACCOUNT_ACCESS_NEAR_RE.search(near))
        for t in _FWD_TOKEN_RE.finditer(window):
            tok = t.group("token")
            lead = window[:t.start()]
            after_colon = bool(re.search(r":\s*$", lead))
            # Short and long numbers are only codes straight after the code wording: "code: 4821",
            # "...on the verification page: 4821", "...in the app: 4821093756". Anywhere else
            # ("contact support: 1800555123", "Request ID: ...") they are years, counts and phone numbers.
            direct_colon = bool(_DIRECT_COLON_LEAD_RE.fullmatch(lead))
            if re.fullmatch(r"\d{4}", tok) and not direct_colon:
                continue
            if re.search(r"(?i)\bending(?:\s+in)?\s*:?\s*$", lead):
                break
            # A label in front of the code ("for WIN64: 482913", "account gamer42: K7QX2") or an
            # aside in brackets ("(valid for 15min)") is not the code.
            bare_brackets = lead.endswith("(") and window[t.end():t.end() + 1] == ")"  # "(482913)" is the code
            if re.match(r"[ \t]*:\s*\S", window[t.end():]) or (lead.rfind("(") > lead.rfind(")") and not bare_brackets):
                continue
            if not any(ch.isdigit() for ch in tok):
                tok_start = m.end() + t.start()
                if _NEGATIVE_PREFIX_RE.search(joined[max(0, tok_start - 56):tok_start]):  # "Error: FALSE"
                    continue
                # With no sign-in wording in the subject, an all-caps letter code still counts after
                # "enter the following code into your browser: QHFKXWT" next to account-access wording
                # (Humble Bundle) or after "use the confirmation code ...: X" next to sign-in wording.
                upper_code = bool(re.fullmatch(r"[A-Z]{6,10}|[A-Z]{3,6}-[A-Z]{3,6}", tok))
                if weak_subject:
                    if (
                        upper_code
                        and after_colon
                        and not any_promo  # "Sign in to redeem" does not make a voucher a login code
                        and (
                            (re.match(r"(?i)enter(?:ing)?\s+the\s+following\s", anchor) and access_near)
                            # "Please use the confirmation code below ... Confirmation Code: X ... activate your account"
                            or (re.search(r"(?i)\b(?:confirmation|verification)\s+code\b", anchor) and strong_near)
                        )
                    ):
                        letters(tok)
                        return
                    continue
                if promo:
                    continue
                first = not lead.strip(" \t\n:*_=~-")
                fenced = bool(re.search(r"[*_=~]{3,}\s*$", lead)) and bool(
                    re.match(r"\s*[*_=~]{3,}", window[t.end():])
                )
                camel = any(ch.isupper() for ch in tok[1:]) and any(ch.islower() for ch in tok)
                # Letter-only codes: fenced by decoration (MyGreenhouse) or an interior-capital token
                # straight after the anchor (Notion) that is not a word-built brand (PayPal, GitHub),
                # or all-caps after a colon (Mojang, below).
                # A brand header sits alone on its line ("iCloud\n\nTo verify..."); a flattened Notion code
                # shares its line ("QvZkmx Never share this code"). Well-known brands are never codes.
                rest = window[t.end():].split("\n", 1)[0]
                alone = not rest.strip()
                header = bool(re.fullmatch(r"(?:[ \t]+[A-Z][A-Za-z]*){1,3}[ \t]*", rest))  # "OneDrive Support"
                brand = tok.lower() in _KNOWN_BRANDS or ((alone or header) and _looks_like_brand(tok))
                if 6 <= len(tok) <= 10 and (fenced or (first and camel and not brand)):
                    letters(tok)
                    return
                # "Confirmation code:" also heads booking references, so it only counts with sign-in
                # wording near it and nothing about bookings (Square Enix registration, Bluesky).
                strong = bool(_STRONG_FWD_ANCHOR_RE.search(anchor)) or (
                    bool(re.search(r"(?i)\bconfirmation\s+code\b", anchor))
                    and strong_near
                    and not any_promo
                )
                if strong and upper_code and after_colon:
                    letters(tok)
                    return
                # Steam Guard codes come from an alphabet that includes letters, so about one in six
                # has no digit at all ("...login to account name: FGWWC", "...your account: Login Code WPDJK").
                # Before 2015 the mail said "special access code ... in the Steam Client" instead.
                if (
                    len(tok) == 5
                    and tok.isupper()
                    and steam_mail
                    and re.search(r"(?i)(?::|\blogin\s+code)\s*$", lead)
                ):
                    letters(tok)
                    return
                continue
            add_cand(
                text=joined,  # full text, so context checks see words before the anchor too
                start=m.end() + t.start("token"),
                end=m.end() + t.end("token"),
                raw_token=tok,
                source="body",
                confidence="med",
                # A bare 4-digit number keeps the year check (1990-2099 is never taken).
                directly_anchored=not re.fullmatch(r"\d{4}", tok),
                allow_mixed_case=any(ch.islower() for ch in tok),
                # Instagram sends 10-digit login codes ("use this code in the app: 4821093756").
                allow_long_numeric=direct_colon and not weak_subject,
            )
            if candidates:
                return
            # A rejected token (e.g. a username like "gamer42") does not end the window: the
            # code can follow it ("... to login to account gamer42: K7QX2").

    if weak_subject:
        return

    # Pass 6: letter-only code. Either the whole body is one token (Notion), or the token sits on
    # its own line right after a "...code is:" line, optionally fenced by decoration lines.
    strip_chars = "*_`\"'[]() "
    body_lines = [ln.strip() for ln in masked_body.split("\n") if ln.strip()]
    if len(body_lines) == 1 and _LETTER_CODE_RE.fullmatch(body_lines[0].strip(strip_chars)):
        letters(body_lines[0].strip(strip_chars))
        return
    prev = ""
    for ln in body_lines:
        if _DECORATION_LINE_RE.fullmatch(ln):
            continue
        cleaned = ln.strip(strip_chars)
        if prev and _COLON_ANCHOR_END_RE.search(prev) and _LETTER_CODE_RE.fullmatch(cleaned):
            # "Confirmation code:\nHMABCDEF" in a booking, "Error code:\nTIMEOUT"
            at = masked_body.find(cleaned)
            near = masked_body[max(0, at - 200):at + len(cleaned) + 200]
            confirmation = bool(re.search(r"(?i)\bconfirmation\s+code", prev))
            if not (
                _NON_AUTH_MODIFIER_RE.search(prev[-40:])
                or _PROMO_OR_BOOKING_NEAR_RE.search(near)
                or (confirmation and not _STRONG_AUTH_NEAR_RE.search(near))  # "Thank you for your order!"
            ):
                letters(cleaned)
            return
        prev = ln

    # Pass 7: exactly one distinct 6-8 digit number anywhere in an auth email (Disney+, Cake Equity).
    hits = list(_SOLE_NUMERIC_RE.finditer(joined))
    if not _SOLE_NUMERIC_SUBJECT_RE.search(masked_subject) or _SOLE_NUMERIC_SUBJECT_NEG_RE.search(masked_subject):
        return
    if (
        len({h.group(0) for h in hits}) == 1
        and not _FWD_NEGATIVE_CONTEXT_RE.search(joined[max(0, hits[0].start() - 160):hits[0].start()])
        # "Session 92961083", "Company number 63821691", "722180 accounts were protected"
        and not _SOLE_NUMERIC_LABEL_RE.search(joined[max(0, hits[0].start() - 24):hits[0].start()])
        and not _SOLE_NUMERIC_COUNT_RE.match(joined[hits[0].end():hits[0].end() + 24])
    ):
        add_cand(
            text=joined,
            start=hits[0].start(),
            end=hits[0].end(),
            raw_token=hits[0].group(0),
            source="body",
            confidence="low",
            directly_anchored=False,
        )


def extract_otp_codes(
    subject: str,
    snippet: str,
    body_text: str,
    *,
    include_link: bool = False,
    untrusted_anomaly: bool = False,
) -> dict[str, Any]:
    """Deterministic zero-LLM OTP / PIN / verification code extractor."""
    norm_subject = _normalize_text(subject)
    norm_snippet = _normalize_text(snippet)
    norm_body = _normalize_text(body_text)

    magic_links = (
        _extract_magic_links((norm_body, norm_snippet, norm_subject))
        if (include_link and not untrusted_anomaly)
        else []
    )

    masked_subject = _mask_urls_and_emails(norm_subject)
    masked_body = _mask_urls_and_emails(norm_body)
    masked_snippet = _mask_urls_and_emails(norm_snippet)
    if _PAYMENT_RECEIPT_RE.search(masked_body):
        # In card receipts "Authorization Code" is the bank's approval number; neutralise the
        # phrase so no anchor or auth-context rule treats it as a login code.
        masked_subject, masked_body, masked_snippet = (
            _PAYMENT_AUTH_CODE_RE.sub("approval ref", t) for t in (masked_subject, masked_body, masked_snippet)
        )
    if _MEETING_INVITE_RE.search(masked_subject) or _MEETING_INVITE_RE.search(masked_body):
        # Meeting invites carry a "Passcode"/"PIN" for joining the call, not for signing in.
        masked_subject, masked_body, masked_snippet = (
            _MEETING_PASSCODE_RE.sub("meeting key", t) for t in (masked_subject, masked_body, masked_snippet)
        )

    combined = "\n".join(p for p in (masked_subject, masked_body, masked_snippet) if p)
    has_auth_context = bool(combined and _EMAIL_AUTH_CONTEXT_RE.search(combined))

    sources: tuple[tuple[str, str], ...] = (
        ("subject", masked_subject),
        ("body", masked_body),
        ("snippet", masked_snippet),
    )

    raw_candidates: list[dict[str, Any]] = []
    # Real mail yields a few dozen candidate tokens; padded mail ("2024\n" x 10000) would run the
    # context checks on every one, so stop looking after this many.
    attempts = [0]

    def capped() -> bool:
        return attempts[0] > _MAX_CODE_ATTEMPTS

    def add_cand(
        *,
        text: str,
        start: int,
        end: int,
        raw_token: str,
        source: str,
        confidence: str,
        directly_anchored: bool,
        allow_mixed_case: bool = False,
        allow_long_numeric: bool = False,
        allow_match_id: bool = False,
    ) -> None:
        classified = _classify_token(
            raw_token,
            allow_generic_prefix=directly_anchored,
            allow_mixed_case=allow_mixed_case,
            allow_long_numeric=allow_long_numeric,
            allow_match_id=allow_match_id,
        )
        if classified is None:
            return
        # Ordinary words never classify, so only code-shaped tokens count towards the cap.
        attempts[0] += 1
        if attempts[0] > _MAX_CODE_ATTEMPTS:
            return
        norm_code, kind = classified
        if _is_false_positive_context(
            text,
            start,
            end,
            norm_code,
            kind,
            directly_anchored=directly_anchored,
        ):
            return
        raw_candidates.append(
            {
                "code": norm_code,
                "raw_code": raw_token.strip(),
                "confidence": confidence,
                "source": source,
                "kind": kind,
            }
        )

    for source_name, text in sources:
        if not text:
            continue

        # Pass 1: Anchor before code (whitespace/newline or compact colon/equals)
        for pattern in (_ANCHOR_BEFORE_RE, _ANCHOR_COMPACT_RE, _ANCHOR_MATCH_ID_RE):
            for m in pattern.finditer(text):
                if capped():
                    break
                anchor_txt = m.group("anchor")
                # Check immediately before anchor for negative modifier (e.g. "promo code", "zip code", "order confirmation code")
                pre_anchor = text[max(0, m.start("anchor") - 24):m.start("anchor")]
                if _NON_AUTH_MODIFIER_RE.search(anchor_txt) or _NON_AUTH_MODIFIER_RE.search(pre_anchor):
                    continue
                if _NEGATED_USE_BEFORE_ANCHOR_RE.search(text[max(0, m.start("anchor") - 40):m.start("anchor")]):
                    continue
                tok = m.group("token")
                # Lowercase tokens matched via re.I are only kept as digit+letter mixed codes.
                add_cand(
                    text=text,
                    start=m.start("token"),
                    end=m.end("token"),
                    raw_token=tok,
                    source=source_name,
                    confidence="high",
                    directly_anchored=True,
                    allow_mixed_case=any(ch.islower() for ch in tok),
                    allow_match_id=pattern is _ANCHOR_MATCH_ID_RE,
                )

        # Pass 2: Code before anchor on the same line (e.g. "482910 is your Google verification code")
        for m in _CODE_BEFORE_ANCHOR_RE.finditer(text):
            if capped():
                break
            anchor_txt = m.group("anchor")
            if _NON_AUTH_MODIFIER_RE.search(anchor_txt):
                continue
            tok = m.group("token")
            if any(ch.islower() for ch in tok):
                continue
            add_cand(
                text=text,
                start=m.start("token"),
                end=m.end("token"),
                raw_token=tok,
                source=source_name,
                confidence="high",
                directly_anchored=True,
            )

        for m in _USE_CODE_AS_ANCHOR_RE.finditer(text):
            if capped():
                break
            tok = m.group("token")
            if any(ch.islower() for ch in tok) or _NEGATION_BEFORE_RE.search(text[max(0, m.start() - 24):m.start()]):
                continue
            add_cand(
                text=text,
                start=m.start("token"),
                end=m.end("token"),
                raw_token=tok,
                source=source_name,
                confidence="high",
                directly_anchored=True,
            )

        # Pass 3: Prefixed G-123456 and bare "Code: <tok>" in an auth email
        if has_auth_context:
            for m in _GOOGLE_PREFIXED_RE.finditer(text):
                if capped():
                    break
                add_cand(
                    text=text,
                    start=m.start("token"),
                    end=m.end("token"),
                    raw_token=m.group("token"),
                    source=source_name,
                    confidence="high",
                    directly_anchored=True,
                )
            for m in _BARE_CODE_LABEL_RE.finditer(text):
                if capped():
                    break
                pre_anchor = text[max(0, m.start("anchor") - 24):m.start("anchor")]
                if _NON_AUTH_MODIFIER_RE.search(pre_anchor):
                    continue
                tok = m.group("token")
                add_cand(
                    text=text,
                    start=m.start("token"),
                    end=m.end("token"),
                    raw_token=tok,
                    source=source_name,
                    confidence="high",
                    directly_anchored=True,
                    allow_mixed_case=any(ch.islower() for ch in tok),
                )

        # Pass 4: Standalone code line inside an auth email
        if has_auth_context and source_name in ("body", "snippet"):
            lines = text.split("\n")
            prev_non_empty = ""
            offset = 0
            for ln in lines:
                if capped():
                    break
                ln_len = len(ln)
                stripped = ln.strip()
                cleaned = stripped.strip("*_`\"'[]()|").strip()
                mixed = any(ch.islower() for ch in cleaned)
                shape_ok = (
                    re.fullmatch(r"[A-Za-z0-9]{6,10}", cleaned) if mixed else _STANDALONE_CODE_RE.match(cleaned)
                )
                if cleaned and shape_ok:
                    # "Account number:" above a number is not a code, but "Enter the code below to
                    # finish creating your account:" is: an explicit code instruction wins.
                    prev_blocks = bool(prev_non_empty and _PREV_LINE_NEGATIVE_RE.search(prev_non_empty)) and not (
                        _PREV_LINE_CODE_INSTRUCTION_RE.search(prev_non_empty)
                    )
                    if not prev_blocks:
                        tok_pos = ln.find(cleaned)
                        abs_start = offset + (tok_pos if tok_pos >= 0 else 0)
                        abs_end = abs_start + len(cleaned)
                        add_cand(
                            text=text,
                            start=abs_start,
                            end=abs_end,
                            raw_token=cleaned,
                            source=source_name,
                            confidence="med",
                            directly_anchored=False,
                            allow_mixed_case=mixed,
                        )
                if stripped:
                    prev_non_empty = stripped
                offset += ln_len + 1

    if not raw_candidates and (has_auth_context or _FALLBACK_SUBJECT_RE.search(masked_subject)):
        _fallback_passes(masked_subject, masked_body, add_cand=add_cand, candidates=raw_candidates)

    conf_rank = {"high": 3, "med": 2, "low": 1}
    kind_rank = {
        "prefixed": 7,
        "spaced_numeric": 6,
        "numeric": 5,
        "match_id": 5,
        "alphanumeric": 4,
        "alphanumeric_mixed": 3,
        "alphanumeric_short": 2,
        "letters": 1,
    }
    src_rank = {"subject": 3, "body": 2, "snippet": 1}

    best_by_code: dict[str, tuple[tuple[int, int, int, int], dict[str, Any]]] = {}
    if raw_candidates and not _FALLBACK_SUBJECT_RE.search(masked_subject) and not _STRONG_AUTH_NEAR_RE.search(combined):
        # No sign-in wording anywhere: a word+number token (HOLIDAY24, MAKE2024) is a promo code.
        raw_candidates = [c for c in raw_candidates if not re.fullmatch(r"[A-Z]{5,}\d{2,4}", str(c["raw_code"]))]
    if raw_candidates and _PROMO_CODE_SUBJECT_RE.search(masked_subject) and not _PROMO_OVERRIDE_RE.search(combined):
        # "Your promo code" in the subject, "sign in and enter this code: X" in the body: the body's
        # context check never sees the subject. Only the phrase "promo code" counts: a lone "shop" or
        # "rewards" is often the sender's name ("Sign in to Example Shop").
        raw_candidates = []
    for idx, cand in enumerate(raw_candidates):
        score = (
            conf_rank.get(cand["confidence"], 0),
            kind_rank.get(cand["kind"], 0),
            src_rank.get(cand["source"], 0),
            -idx,
        )
        key = cand["code"]
        if key not in best_by_code or score > best_by_code[key][0]:
            best_by_code[key] = (score, cand)

    ranked = [item[1] for item in sorted(best_by_code.values(), key=lambda pair: pair[0], reverse=True)]
    best = ranked[0] if ranked else None

    return {
        "code": best["code"] if best else None,
        "raw_code": best["raw_code"] if best else None,
        "confidence": best["confidence"] if best else None,
        "candidates": ranked,
        "magic_links": magic_links,
        # Whether the mail reads like auth mail at all, so a caller can say "auth mail arrived
        # but no code could be extracted".
        "auth_context": has_auth_context,
    }
