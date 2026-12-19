"""One-line root causes for known failures, matched against a failure's class then its id.

First match wins. ``--write-known`` uses these to fill the ``reason`` column, so a new failure that
matches no rule is written as ``UNCLASSIFIED`` and has to be looked at before it can be accepted.
"""
from __future__ import annotations

import re

_WEAK_SUBJECT = (
    "subject has no auth word, so the recall passes never run and only a direct anchor can find the code"
)
_NOTION_ALONE = (
    "letter-only code is found only when it is the whole body or the very first token; any other text hides it"
)
_SOLE_NUMBER = (
    "code found only by the sole-number pass, which gives up when the mail holds a second 6-8 digit number"
)
_NO_REASON = (
    "unextractable-mail reason is only raised for messages already in mailhub.db, never for live-only mail"
)

_RULES: tuple[tuple[str, str], ...] = (
    # --- extraction: missed codes ---------------------------------------------------------------
    (r"steam5_letters", "5-character Steam Guard code with no digit is rejected (digit and letter both required)"),
    (r"upletters_hy33", "hyphenated uppercase code with no digit (ABC-DEF) is rejected"),
    (r"edge/alnum_all_letters", "uppercase alphanumeric code that drew no digit is rejected as a word"),
    (r"edge/title_case_letters_code", "Title-case letter-only code cannot be told from a word"),
    (r"edge/pin_in_year_range_standalone", "4-digit code in 1990-2099 on its own line is dropped as a year"),
    (r"edge/snippet_cut_mid_code_anchored",
     "snippet cut inside the code is anchored (high) and outranks the full code on its own body line (med)"),
    (r"long_numeric/num(9|10)", "9 and 10 digit numeric codes are not a recognised shape"),
    (r"notion/login_code_then_warning/letters_lower6",
     "all-lowercase letter-only code before trailing text is treated as a word"),
    (r"pos/notion/workspace_deletion/(letters_camel6|words4)",
     "letter-only or hyphenated-word code under a repeated heading line is not recognised"),
    (r"pos/notion/code_in_subject/words4", "hyphenated-word code placed in the subject is never read"),
    (r"phrasing/token_label", "'verification token ...: CODE' has no direct anchor and the subject gives no fallback"),
    (r"decoration/markdown_heading", "code on a '# 123456' line is rejected because of the leading #"),
    (r"split_digits/cells", "one table cell per character becomes one character per line after HTML conversion"),
    (r"split_digits/spans/upalnum6", "letters and digits separated by spaces (K 7 M 9 P 2) are not a shape"),
    (r"weak_subject/enter_below_then_code",
     f"{_WEAK_SUBJECT}; the line above the code says 'account', which blocks the standalone-line pass"),
    (r"meta/rendering/htmlflat/pos/weak_subject",
     f"{_WEAK_SUBJECT}; found on its own line, missed once the same HTML is flattened to one line"),
    (r"weak_subject", _WEAK_SUBJECT),
    # --- extraction: false positives ------------------------------------------------------------
    (r"neg/meeting/", "meeting passcode in a Zoom/Teams/webinar invite is returned as a login code"),
    (r"neg/promo/gift_card", "gift card PIN is returned as a login PIN"),
    (r"neg/order/reservation_confirmation_code", "booking 'Confirmation code' is returned as a login code"),
    (r"neg/auth_no_code/code_in_image", "auth mail without a code: the only long number (company number) is returned"),
    (r"neg/auth_no_code/code_was_used", "auth mail without a code: the only long number (session id) is returned"),
    (r"neg/newsletter/security_digest",
     "newsletter with 'one-time codes' in the subject: its only 6-digit statistic is returned"),
    (r"neg/ambiguity/two_bare_numbers", "two different unlabelled numbers: the first is returned instead of nothing"),
    # --- metamorphic ----------------------------------------------------------------------------
    (r"meta/substitution/digits_then_capitalised/",
     "mixed-case code that starts with 4+ digits then a capital and a lowercase letter (3059Oq) is cut to the "
     "digits by the glued-digits pass: a wrong code is returned"),
    (r"meta/substitution/digits_then_letters/.*upalnum_hy44",
     "hyphenated code whose first group is all digits (2561-TSUT) is cut to that group: a wrong code is returned"),
    (r"meta/neg_noise/security_boilerplate/neg/order/invoice_due",
     "'Biller code: N' is read as a login code once a footer mentions verification codes"),
    (r"meta/neg_noise/security_boilerplate/neg/promo/birthday_treat",
     "voucher code alone on a line is returned once a footer mentions verification codes"),
    (r"meta/neg_whitespace/wrap72/neg/meeting/meet_phone_pin",
     "a line wrap inside a 9-digit dial-in PIN leaves 'PIN: 123 456', which is read as a login PIN"),
    (r"meta/noise/.*/pos/notion/", _NOTION_ALONE),
    (r"meta/noise/unrelated_numbers/", _SOLE_NUMBER),
    # --- lookup and wait ------------------------------------------------------------------------
    (r"scn/.*/reason$|scn/random/reason", _NO_REASON),
    (r"scn/service_token_unlisted_country_suffix",
     "--service token fails for a real sender under a two-part suffix missing from the built-in list"),
    (r"scn/get_.*behind_six_newer_mails",
     "get fetches only the 5 newest matches once, so a code behind 5 newer non-code mails is not found"),
    (r"scn/wait_without_service_code_behind_eleven_newer_mails",
     "live search asks for 10 results; with 10 newer mails in the window the code is never listed"),
)


def reason_for(fail_id: str, klass: str) -> str:
    for pattern, reason in _RULES:
        if re.search(pattern, klass) or re.search(pattern, fail_id):
            return reason
    return ""
