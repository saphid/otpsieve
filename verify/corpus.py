"""Labelled synthetic corpus for the OTP extractor: positives and hard negatives.

Every sender, address, code and sentence here is invented. Layouts follow how the gateway delivers
mail: HTML flattened to one line, words glued across dropped tags, ``***`` fences, a code alone on
a line, a code only in the subject. Cases are templates x code shapes x renderings, drawn from a
per-case seeded RNG so that changing the extractor never changes the corpus.
"""
from __future__ import annotations

import random
import re
from dataclasses import dataclass, field

from .codes import SHAPES
from .render import render, snippet_of


@dataclass(frozen=True)
class Message:
    """What the extractor sees, plus the blocks it was rendered from."""

    subject: str
    blocks: tuple[str, ...]
    rendering: str
    raw_code: str | None = None
    snippet_override: str | None = None
    body_override: str | None = None

    @property
    def body(self) -> str:
        if self.body_override is not None:
            return self.body_override
        return render(self.blocks, self.rendering, self.raw_code)

    @property
    def snippet(self) -> str:
        return self.snippet_override if self.snippet_override is not None else snippet_of(self.blocks)


@dataclass(frozen=True)
class Case:
    id: str
    category: str
    polarity: str  # "pos" | "neg"
    message: Message
    expected: str | None
    expected_kind: str | None = None
    template: str = ""
    shape: str | None = None
    note: str = ""
    pinned: tuple[str, ...] = ()  # blocks the label depends on; minimisation never drops them

    @property
    def subject(self) -> str:
        return self.message.subject

    @property
    def snippet(self) -> str:
        return self.message.snippet

    @property
    def body(self) -> str:
        return self.message.body

    def as_record(self) -> dict[str, object]:
        return {
            "id": self.id,
            "category": self.category,
            "subject": self.subject,
            "snippet": self.snippet,
            "body": self.body,
            "expected": self.expected,
            "expected_kind": self.expected_kind,
        }


@dataclass(frozen=True)
class PosTemplate:
    family: str
    name: str
    subject: str
    blocks: tuple[str, ...]
    shapes: tuple[str, ...]
    renderings: tuple[str, ...] = ("plain", "flat")

    @property
    def key(self) -> str:
        return f"{self.family}/{self.name}"

    def message(self, raw_code: str, rendering: str) -> Message:
        return Message(
            subject=self.subject.replace("{code}", raw_code),
            blocks=tuple(b.replace("{code}", raw_code) for b in self.blocks),
            rendering=rendering,
            raw_code=raw_code,
        )


@dataclass(frozen=True)
class NegTemplate:
    category: str
    name: str
    subject: str
    blocks: tuple[str, ...]
    renderings: tuple[str, ...] = ("plain", "flat")
    pin_all: bool = False  # the mail is a negative only as a whole (two rival numbers, say)

    @property
    def key(self) -> str:
        return f"{self.category}/{self.name}"


def _p(
    family: str,
    name: str,
    subject: str,
    blocks: tuple[str, ...],
    shapes: tuple[str, ...],
    renderings: tuple[str, ...] = ("plain", "flat"),
) -> PosTemplate:
    return PosTemplate(family, name, subject, blocks, shapes, renderings)


_IGNORE = "If you didn't request this, you can safely ignore this email."

POSITIVE_TEMPLATES: tuple[PosTemplate, ...] = (
    # --- Google ---------------------------------------------------------------------------------
    _p("google", "account_standalone", "Google Verification Code", (
        "Google Verification Code",
        "Dear Google User,",
        "We received a request to access your Google Account through your email address. "
        "Your Google verification code is:",
        "{code}",
        "If you did not request this code, it is possible that someone else is trying to access your "
        "Google Account. Do not forward or give this code to anyone.",
        "Sincerely yours, The Google Accounts team",
    ), ("num6",)),
    _p("google", "gprefix_sentence", "Your Google verification code", (
        "{code} is your Google verification code.",
        "Don't share it with anyone. Google will never ask you for this code.",
    ), ("gpre",)),
    _p("google", "gprefix_subject_only", "{code} is your Google verification code", (
        "Use this code to finish setting up your account. It expires in 30 minutes.",
        "You received this message because this address was used to set up a Google Account.",
    ), ("gpre", "num6"), ("plain",)),
    _p("google", "recovery_email", "Verify your recovery email", (
        "Google received a request to use this address as a recovery email for a Google Account.",
        "Use this code to finish setting up this recovery email:",
        "{code}",
        "This code will expire in 24 hours.",
        "If you don't recognise this request, you can safely ignore this email.",
    ), ("num6",)),
    # --- Amazon ---------------------------------------------------------------------------------
    _p("amazon", "otp_paren", "Amazon password assistance", (
        "To authenticate, please use the following One Time Password (OTP):",
        "{code}",
        "Don't share this OTP with anyone. Our customer service team will never ask you for your "
        "password, OTP, credit card or banking info.",
        "We hope to see you again soon.",
    ), ("num6",)),
    _p("amazon", "signin_attempt", "Amazon sign-in attempt", (
        "Someone is trying to sign in to your account.",
        "When: 18 Dec 2026 10:42 AEDT",
        "Device: Firefox on Linux",
        "Near: New South Wales, Australia",
        "If this was you, your verification code is:",
        "{code}",
        "Don't share it with others.",
    ), ("num6",)),
    _p("amazon", "new_account", "Verify your new Amazon account", (
        "To verify your email address, please use the following One Time Password (OTP):",
        "{code}",
        "Do not share this OTP with anyone. Amazon takes your account security very seriously.",
    ), ("num6",), ("flat", "tight")),
    # --- IKEA -----------------------------------------------------------------------------------
    _p("ikea", "one_time_code", "One-time code to access your IKEA account.", (
        "Enter the six-digits in the view where you requested the IKEA One-time code.",
        "{code}",
        "Please do not share this code with anyone.",
    ), ("num6",), ("glued", "flat", "plain")),
    _p("ikea", "one_time_code_hello", "One-time code to access your IKEA account.", (
        "Hej!",
        "Here is the one-time code you asked for.",
        "{code}",
        "The code is valid for 15 minutes.",
    ), ("num6",), ("glued", "flat")),
    # --- Disney+ --------------------------------------------------------------------------------
    _p("disney", "passcode_verify", "Your one-time passcode for Disney+", (
        "Use this passcode to verify the email address associated with your MyDisney account. "
        "It will expire in 15 minutes.",
        "{code}",
        "If you did not make this request, contact us.",
        "Disney, 500 South Buena Vista Street, Burbank, CA 91521.",
    ), ("num6",)),
    _p("disney", "passcode_login", "Your one-time passcode for Disney+", (
        "Is this you signing in? Here is the one-time passcode you'll need.",
        "{code}",
        "You have 15 minutes before it expires. Don't share it with anyone.",
    ), ("num6",)),
    # --- Steam Guard ----------------------------------------------------------------------------
    _p("steam", "new_device", "Your Steam account: Access from new web or mobile device", (
        "Dear samplays,",
        "Here is the Steam Guard code you need to access your account:",
        "Login Code",
        "{code}",
        "If this wasn't you, change your Steam password and your email password.",
    ), ("steam5", "steam5_letters"), ("flat", "plain", "long")),
    _p("steam", "new_computer", "Your Steam account: Access from new computer", (
        "Dear samplays,",
        "To complete this process, enter the following special access code into the Steam Guard "
        "window to log in again:",
        "{code}",
        "Thanks for helping us keep your account secure.",
    ), ("steam5", "steam5_letters"), ("flat",)),
    # --- Facebook -------------------------------------------------------------------------------
    _p("facebook", "recovery_subject_and_body", "{code} is your Facebook account recovery code", (
        "Hi Sam,",
        "We received a request to reset your Facebook password.",
        "Enter the following password reset code:",
        "{code}",
        "Alternatively, you can directly change your password.",
        "Didn't request this change? If you didn't request a new password, let us know.",
    ), ("num8", "num6")),
    _p("facebook", "recovery_subject_only", "{code} is your Facebook account recovery code", (
        "Hi Sam,",
    ), ("num8", "num6"), ("plain",)),
    _p("facebook", "confirmation_prefixed", "{code} is your Facebook confirmation code", (
        "Hi Sam,",
        "You recently added this email address to your Facebook account. To confirm it, you may be "
        "asked to enter this confirmation code:",
        "{code}",
        "Thanks, The Facebook Team",
    ), ("fbpre", "num5"), ("flat",)),
    # --- Notion ---------------------------------------------------------------------------------
    _p("notion", "login_code_then_warning", "Your temporary Notion login code", (
        "{code}",
        "Never share this code with anyone. Our team will never ask for it.",
    ), ("upalnum6", "letters_camel6", "mixed6", "lower6", "letters_lower6")),
    _p("notion", "subject_is_body_token", "Your temporary Notion login code is", (
        "{code}",
    ), ("words4", "letters_camel6", "lower6", "upalnum6", "letters_lower8"), ("plain",)),
    _p("notion", "workspace_deletion", "Your code to verify your workspace deletion", (
        "Your code to verify your workspace deletion",
        "{code}",
    ), ("lower6", "letters_camel6", "mixed6", "words4"), ("tight", "flat")),
    _p("notion", "code_in_subject", "Your temporary Notion login code is {code}", (
        "You can also click the button below to log in. This code and link expire shortly.",
        "If you didn't try to log in, you can safely ignore this email.",
    ), ("words4", "upalnum6", "lower6"), ("plain",)),
    # --- Linear ---------------------------------------------------------------------------------
    _p("linear", "copy_code", "Login for Linear", (
        "You requested to log in to Linear. Click the button below to sign in:",
        "Login to Linear",
        "This link and code will only be valid for the next 5 minutes. If you can't click on the "
        "link, you can also copy the verification code into your browser:",
        "{code}",
    ), ("upalnum10", "lower10", "mixed10"), ("flat", "plain", "long")),
    # --- Banks ----------------------------------------------------------------------------------
    _p("bank", "security_code_requested", "Here's your security code", (
        "Hi Samantha,",
        "This is your security code as requested: {code}.",
        "It expires in 5 minutes.",
    ), ("num6",)),
    _p("bank", "otp_transaction", "Your one-time password", (
        "Your One Time Password (OTP) for the payment of AUD 1,250.00 to the account ending 4821 "
        "is {code}.",
        "It is valid for 5 minutes. Never share it with anyone, including bank staff.",
    ), ("num6", "num8")),
    _p("bank", "secure_code_phone", "Your Harbourline secure code", (
        "Your Harbourline Bank secure code is {code}.",
        "It expires in 10 minutes. We will never call you to ask for this code.",
        "If you did not request it, call us on 13 00 00 or +61 2 5550 0123 from overseas.",
    ), ("num6",)),
    _p("bank", "card_purchase", "Verification code for your online purchase", (
        "You are making a purchase of $84.50 at Example Outfitters with your card ending in 4821.",
        "Your verification code is {code}.",
        "This code expires in 10 minutes.",
    ), ("num6",)),
    _p("bank", "code_in_subject", "Your Meridian one-time code is {code}", (
        "Use it to approve the new payee you just added in internet banking.",
        "If this wasn't you, call the number on the back of your card.",
    ), ("num6", "num8"), ("plain",)),
    _p("bank", "authorization_label", "Meridian Authentication", (
        "Meridian Authorization Code: {code}",
        "Code expires in 10 minutes.",
    ), ("num6",)),
    # --- Generic SaaS (invented brands) ---------------------------------------------------------
    _p("generic", "is_sentence", "Your Tallybird verification code", (
        "Hi Sam,",
        "Your verification code is {code}. It expires in 10 minutes.",
        _IGNORE,
    ), ("num4", "num5", "num6", "num7", "num8", "upalnum6", "upalnum8", "sp33", "hy33", "sp44",
        "upalnum_hy44", "mixed8", "lower6"), ("plain", "flat", "long")),
    _p("generic", "colon_then_code", "Your Northwind verification code", (
        "Your verification code is:",
        "{code}",
        "Enter it on the sign-in page to continue.",
    ), ("num6", "upalnum8", "sp33", "sp1x6", "mixed6"), ("plain", "tight", "flat")),
    _p("generic", "standalone_bold", "Confirm your sign-in", (
        "Hi Sam,",
        "Use the verification code below to finish signing in.",
        "**{code}**",
        "This code expires in 10 minutes.",
    ), ("num6", "upalnum6", "mixed6", "hy33"), ("plain",)),
    _p("generic", "standalone_plain", "Sign in to Quillbase", (
        "Use the code below to finish signing in.",
        "{code}",
        "This code expires in 15 minutes.",
    ), ("num6", "num8", "upalnum6", "mixed6", "sp33")),
    _p("generic", "subject_only_leading", "{code} is your Tallybird verification code", (
        "Enter it in the browser window where you started signing in. This code expires in 10 minutes.",
        "If you didn't request this email, you can safely ignore it.",
    ), ("num6", "sp33", "upalnum6", "hy33"), ("plain",)),
    _p("generic", "subject_only_trailing", "Your Kestrel login code: {code}", (
        "Paste it into the sign-in page to continue.",
        "For your security, this code can only be used once.",
    ), ("num6", "upalnum8", "sp33"), ("plain",)),
    _p("generic", "subject_brand_code", "Quillbase confirmation code: {code}", (
        "Confirm your email address",
        "Your confirmation code is below. Enter it in your open browser window and we'll help you "
        "get signed in.",
        "{code}",
        "If you didn't request this email, there's nothing to worry about. You can safely ignore it.",
    ), ("upalnum_hy33", "upletters_hy33", "sp33", "num6")),
    _p("generic", "fenced_stars", "Here's your Northwind security code", (
        "Hi SAM,",
        "Your security code is:",
        "********",
        "{code}",
        "********",
        "Enter this code on the site to continue.",
    ), ("letters_lower8", "upalnum8", "num6", "letters_upper7"), ("flat", "tight")),
    _p("generic", "enter_below_colon", "Candidate Portal Access Code", (
        "Hello Sam,",
        "Enter the code below to access your Candidate Portal: {code}",
        "This code expires in 5 minutes.",
    ), ("num6", "upalnum6"), ("flat", "long")),
    _p("generic", "manual_entry", "Please verify your email", (
        "Thanks for signing up. Click the button to verify your email address.",
        "Alternatively, manually enter this code into Kestrel: {code}",
        "If you did not sign up, please ignore this email.",
    ), ("num6",)),
    _p("generic", "copy_paste_field", "Security code for your application to Northwind", (
        "Copy and paste this code into the security code field on your application: {code}",
        "After you enter the code, you can finish your application.",
    ), ("num8", "mixed8"), ("flat",)),
    _p("generic", "six_digit_below", "Your Quillbase verification code", (
        "Please enter the 6-digit code below on the email verification page:",
        "{code}",
        "Remember, beware of scams and never share this code.",
    ), ("num6",)),
    _p("generic", "code_label", "Sign in to Tallybird", (
        "Code: {code}",
        "Valid for 15 minutes.",
    ), ("hy33", "num6", "lower6", "upalnum6")),
    _p("generic", "login_pin", "Your login PIN", (
        "Your temporary login PIN is {code}.",
        "It can be used once.",
    ), ("num4", "num6"), ("flat",)),
    _p("generic", "otp_is", "Your OTP for Kestrel Pay", (
        "Your OTP is {code}. Do not share it with anyone.",
    ), ("num6", "num4"), ("flat",)),
    _p("generic", "code_is_your_otp", "Kestrel Pay sign-in", (
        "{code} is your OTP for signing in to Kestrel Pay. It is valid for 3 minutes.",
    ), ("num6",), ("flat",)),
    _p("generic", "use_code_to", "Verify your email address", (
        "Use code {code} to verify your email address.",
        "This code expires in 30 minutes.",
    ), ("num6", "upalnum6"), ("flat",)),
    _p("generic", "single_use_code", "Your single-use code", (
        "Hi sam,",
        "We received your request for a single-use code to use with your Northwind account.",
        "Your single-use code is: {code}",
        "If you didn't request this code, you can safely ignore this email. Someone else might "
        "have typed your email address by mistake.",
    ), ("num6", "num7")),
    _p("generic", "security_code_label", "Northwind account security code", (
        "Please use the following security code for the Northwind account al*****@example.test.",
        "Security code: {code}",
        "If you don't recognise the Northwind account al*****@example.test, you can click the link "
        "below to remove your email address from that account.",
    ), ("num6", "num7")),
    _p("generic", "device_verification", "[Quillbase] Please verify your device", (
        "Hey samdev!",
        "A sign in attempt requires further verification because we did not recognise your device. "
        "To complete the sign in, enter the verification code on the unrecognised device.",
        "Device: Firefox on Linux",
        "Verification code: {code}",
        "If you did not attempt to sign in to your account, your password may be compromised.",
    ), ("num6",)),
    _p("generic", "sudo_code", "[Quillbase] Sudo email verification code", (
        "Here is your Quillbase sudo authentication code:",
        "{code}",
        "This code is valid for 15 minutes and can only be used once.",
    ), ("num6", "num8")),
    _p("generic", "temp_code_continue", "Your Tallybird code is {code}", (
        "Enter this temporary verification code to continue:",
        "{code}",
        "Please ignore this email if this wasn't you trying to create an account.",
    ), ("num6",)),
    _p("generic", "dash_label", "Verification code", (
        "Verification code - {code}",
        "Enter it within 10 minutes.",
    ), ("num6",), ("flat",)),
    _p("generic", "table_label_value", "Your sign-in details", (
        "Sign-in request",
        "Account sam@example.test",
        "Verification code",
        "{code}",
        "Valid for 10 minutes",
        "Requested from Sydney, Australia",
    ), ("num6", "upalnum6"), ("flat", "plain", "tight")),
    _p("generic", "reference_distractor", "Verify your identity", (
        "Reference: 99887766",
        "Your verification code is {code}",
        "Quote the reference if you contact support.",
    ), ("num6",)),
    _p("generic", "expiry_before_code", "Your Tallybird login code", (
        "Enter this code within 10 minutes to log in: {code}",
        _IGNORE,
    ), ("num6", "upalnum6"), ("flat",)),
    _p("generic", "datetime_distractor", "New sign-in verification", (
        "We noticed a sign-in on 18/12/2026 at 10:42:07 from IP 203.0.113.42.",
        "To continue, enter this verification code: {code}",
        "The code expires at 10:52.",
    ), ("num6",)),
    _p("generic", "password_reset_code", "Reset your Tallybird password", (
        "We received a request to reset your password.",
        "Your password reset code is {code}.",
        "It expires in 30 minutes.",
    ), ("num6",)),
    _p("generic", "grouped_after_label", "Your Northwind verification code", (
        "Your verification code is",
        "{code}",
        "It expires in 10 minutes.",
    ), ("sp222", "sp1x6", "hy44", "sp44"), ("plain", "flat")),
    _p("generic", "long_numeric", "Your Kestrel verification code", (
        "Your verification code is {code}.",
        "It expires in 10 minutes.",
    ), ("num9", "num10"), ("flat",)),
    # --- Phrasing variants: one sentence each, the wording real senders use ---------------------
    _p("phrasing", "use_verification_code_for", "Northwind authentication", (
        "Use verification code {code} for Northwind authentication.",
    ), ("num6",), ("flat",)),
    _p("phrasing", "account_code_is", "Your Kestrel Account Code", (
        "Your Kestrel Account Code is: {code}. Don't share it with anyone.",
    ), ("num6",), ("flat",)),
    _p("phrasing", "security_code_expires", "Your security code", (
        "Your security code is {code}. It expires in 10 minutes. Don't share this code with anyone.",
    ), ("num6",), ("flat",)),
    _p("phrasing", "short_ride_code", "Your Kestrel code", (
        "Your Kestrel code is {code}. Never share this code.",
    ), ("num4", "num6"), ("flat",)),
    _p("phrasing", "enter_bare_number", "Your sign-in code", (
        "Enter {code} when prompted to finish signing in.",
        "This code expires in 10 minutes.",
    ), ("num6",), ("flat",)),
    _p("phrasing", "code_for_brand_is", "Tallybird verification", (
        "Your verification code for Tallybird is: {code}",
    ), ("num6", "upalnum6"), ("flat",)),
    _p("phrasing", "the_code_for_your_account", "Verify your account", (
        "The verification code for your account is {code}.",
    ), ("num6",), ("flat",)),
    _p("phrasing", "heres_your_code", "Your Tallybird login", (
        "Here's your code: {code}",
        "It works for the next 10 minutes.",
    ), ("num6", "upalnum6"), ("flat", "plain")),
    _p("phrasing", "code_you_requested", "The code you requested", (
        "Here is the code you requested: {code}",
    ), ("num6",), ("flat",)),
    _p("phrasing", "login_code_label", "Log in to Quillbase", (
        "Login code: {code}",
        "If you didn't try to log in, ignore this email.",
    ), ("num6", "upalnum8"), ("flat", "plain")),
    _p("phrasing", "access_code_label", "Your Northwind access code", (
        "Access code: {code}",
        "Use it to open your secure document.",
    ), ("num6",), ("flat", "plain")),
    _p("phrasing", "confirmation_code_is", "Confirm your email address", (
        "Your confirmation code is {code}.",
        "Enter it in the app to confirm your email address.",
    ), ("num6",), ("flat",)),
    _p("phrasing", "two_factor_code_label", "Two-factor authentication", (
        "2FA code: {code}",
        "This code is valid for 5 minutes.",
    ), ("num6",), ("flat", "plain")),
    _p("phrasing", "otp_label", "Kestrel Pay one-time PIN", (
        "One-time PIN (OTP): {code}",
        "Do not share it with anyone.",
    ), ("num6",), ("flat", "plain")),
    _p("phrasing", "otp_dash", "Your OTP", (
        "Your OTP - {code}. Valid for 5 minutes.",
    ), ("num6",), ("flat",)),
    _p("phrasing", "passcode_label", "Your Tallybird passcode", (
        "Passcode: {code}",
        "Enter this passcode to unlock your account.",
    ), ("num6",), ("flat", "plain")),
    _p("phrasing", "code_then_is_your", "Tallybird sign-in", (
        "{code} is your verification code for Tallybird.",
    ), ("num6", "upalnum6"), ("flat",)),
    _p("phrasing", "customer_number_then_code", "Your verification code", (
        "Hi Sam (customer 10293847), your verification code is {code}.",
    ), ("num6",), ("flat",)),
    _p("phrasing", "code_then_expiry_parenthesis", "Your Northwind code", (
        "Your code is {code} (expires in 10 min).",
    ), ("num6",), ("flat",)),
    _p("phrasing", "compact_label", "Sign in to Kestrel", (
        "Code:{code}",
        "Do not share this code.",
    ), ("num6",), ("flat", "plain")),
    _p("phrasing", "equals_label", "Sign in to Kestrel", (
        "Verification code = {code}",
    ), ("num6",), ("flat",)),
    _p("phrasing", "token_label", "Your Quillbase device token", (
        "Enter this verification token on your device: {code}",
    ), ("upalnum8",), ("flat",)),
    _p("phrasing", "subject_bracket_brand", "[Tallybird] {code} is your verification code", (
        "Enter the code on the sign-in page.",
    ), ("num6",), ("plain",)),
    _p("phrasing", "subject_colon_brand", "Tallybird: {code} is your sign-in code", (
        "Enter the code on the sign-in page.",
    ), ("num6",), ("plain",)),
    _p("phrasing", "subject_code_dash", "{code} - your Tallybird verification code", (
        "Enter the code on the sign-in page.",
    ), ("num6",), ("plain",)),
    _p("phrasing", "subject_brand_code_bare", "Tallybird verification code {code}", (
        "Enter the code on the sign-in page.",
    ), ("num6",), ("plain",)),
    _p("phrasing", "body_is_only_the_code", "Your Tallybird verification code", (
        "{code}",
    ), ("num6", "upalnum6", "sp33"), ("plain",)),
    # --- Decoration around a code on its own line -----------------------------------------------
    _p("decoration", "backticks", "Your Quillbase verification code", (
        "Use this code to verify your email address.", "`{code}`", "It expires soon.",
    ), ("num6", "upalnum6"), ("plain",)),
    _p("decoration", "dashes", "Your Quillbase verification code", (
        "Use this code to verify your email address.", "--- {code} ---", "It expires soon.",
    ), ("num6",), ("plain", "flat")),
    _p("decoration", "equals_fence", "Your Quillbase verification code", (
        "Use this code to verify your email address.", "==========", "{code}", "==========", "It expires soon.",
    ), ("num6", "upalnum6"), ("tight", "flat")),
    _p("decoration", "pipes", "Your Quillbase verification code", (
        "Use this code to verify your email address.", "| {code} |", "It expires soon.",
    ), ("num6",), ("plain",)),
    _p("decoration", "square_brackets", "Your Quillbase verification code", (
        "Use this code to verify your email address.", "[ {code} ]", "It expires soon.",
    ), ("num6",), ("plain", "flat")),
    _p("decoration", "quote_marker", "Your Quillbase verification code", (
        "Use this code to verify your email address.", "> {code}", "It expires soon.",
    ), ("num6",), ("plain",)),
    _p("decoration", "markdown_heading", "Your Quillbase verification code", (
        "Use this code to verify your email address.", "# {code}", "It expires soon.",
    ), ("num6",), ("plain",)),
    _p("decoration", "underscores", "Your Quillbase verification code", (
        "Use this code to verify your email address.", "__{code}__", "It expires soon.",
    ), ("num6", "upalnum6"), ("plain", "flat")),
    _p("decoration", "single_asterisks", "Your Quillbase verification code", (
        "Use this code to verify your email address.", "*{code}*", "It expires soon.",
    ), ("num6", "mixed6"), ("plain", "flat")),
)


# Mail whose subject says nothing about a code. Real sign-up flows do this often, and the
# extractor's recall passes only run when the subject reads like auth mail.
_WEAK_SUBJECTS: tuple[tuple[str, str], ...] = (
    ("welcome", "Welcome to Tallybird"),
    ("registration", "Complete your registration"),
    ("action_required", "Action required for your Kestrel account"),
)
_WEAK_BODIES: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("anchored_sentence", ("Thanks for signing up!", "Your verification code is {code}."), ("num6",)),
    ("enter_below_then_code", (
        "Enter the code below to finish creating your account:", "{code}", "This code expires in 10 minutes.",
    ), ("num6", "upalnum6")),
    ("type_into_app", ("Thanks for signing up!", "To finish, type this code into the app: {code}"), ("num6",)),
    ("code_then_explanation", (
        "Thanks for signing up!", "{code}", "Enter this code to activate your account.",
    ), ("num6",)),
    ("passcode_then_code", ("Here is your one-time passcode.", "{code}", "It expires in 15 minutes."), ("num6",)),
)
POSITIVE_TEMPLATES += tuple(
    _p("weak_subject", f"{body_name}__{subject_name}", subject, blocks, shapes)
    for subject_name, subject in _WEAK_SUBJECTS
    for body_name, blocks, shapes in _WEAK_BODIES
)


def _n(
    category: str,
    name: str,
    subject: str,
    blocks: tuple[str, ...],
    renderings: tuple[str, ...] = ("plain", "flat"),
) -> NegTemplate:
    return NegTemplate(category, name, subject, blocks, renderings, pin_all=category == "ambiguity")


# Placeholders: {nK} K digits, {upK} uppercase alphanumeric, {mixK} mixed case, {lowK} lowercase
# alphanumeric, {hexK} hex, {promo} a marketing code. Every occurrence draws a fresh value.
NEGATIVE_TEMPLATES: tuple[NegTemplate, ...] = (
    # --- promo / voucher / discount -------------------------------------------------------------
    _n("promo", "checkout_code", "Save 20% today", (
        "Verify your email to unlock member deals.",
        "Use promo code: {promo} at checkout",
        "Offer ends Sunday.",
    )),
    _n("promo", "voucher_numeric", "Your voucher is here", (
        "Thanks for being a member.",
        "Your voucher code: {n4} {n4}",
        "Redeem it online or in store before 31/12/2026.",
    )),
    _n("promo", "confirm_email_bait", "Confirm your email and get 15% off", (
        "Confirm your email address to activate your account.",
        "Then use discount code {promo} on your first order.",
    )),
    _n("promo", "gift_card", "You've received a gift card", (
        "Sam sent you a Northwind gift card.",
        "Gift card code: {up4}-{up4}-{up4}",
        "Value: $50.00",
        "PIN: {n4}",
    )),
    _n("promo", "referral", "Give $20, get $20", (
        "Share your referral code sam{n4} with friends.",
        "They get $20 off and so do you.",
    )),
    _n("promo", "birthday_treat", "A treat for your birthday!", (
        "Show this at the counter.",
        "Birthday treat code below:",
        "{up8}",
    )),
    _n("promo", "code_in_subject", "Use code {promo} for 25% off this weekend", (
        "Our biggest weekend event is here.",
        "Shop now and enter the code at checkout.",
    )),
    _n("promo", "one_time_discount", "A one-time offer just for you", (
        "Your one-time discount code is {promo}.",
        "Valid until midnight.",
    )),
    _n("promo", "numeric_coupon", "Your coupon inside", (
        "Coupon code {n6} gives you free delivery on orders over $60.",
        "Sign in to your account to apply it.",
    )),
    # --- meetings / dial-in ----------------------------------------------------------------------
    _n("meeting", "zoom_invite", "Invitation: Project sync @ Thu 18 Dec 2026 2pm", (
        "Sam is inviting you to a scheduled Zoom meeting.",
        "Join Zoom Meeting https://example.zoom.test/j/{n11}?pwd=aBcDeF",
        "Meeting ID: {n3} {n4} {n4}",
        "Passcode: {n6}",
        "One tap mobile +61280156011,,{n11}#,,,,*{n6}# Australia",
    )),
    _n("meeting", "zoom_alnum_passcode", "Invitation: Interview with Northwind", (
        "Sign in to Zoom to join.",
        "Meeting ID: {n11}",
        "Passcode: {mix8}",
    )),
    _n("meeting", "teams_invite", "Design review", (
        "Microsoft Teams meeting",
        "Join on your computer, mobile app or room device",
        "Meeting ID: {n3} {n3} {n3} {n3}",
        "Passcode: {mix6}",
        "Or call in (audio only) +61 2 5550 1234,,{n9}# Australia, Sydney",
        "Phone Conference ID: {n3} {n3} {n3}#",
    )),
    _n("meeting", "dialin_access_code", "Webinar Thursday", (
        "Verify your seat.",
        "Dial-in Number: 1 800 555 0199",
        "Access Code {n6}",
    )),
    _n("meeting", "meet_phone_pin", "Updated invitation: Standup", (
        "Join with Google Meet",
        "Join by phone (AU) +61 2 5550 1235 PIN: {n3} {n3} {n3}#",
    )),
    _n("meeting", "webinar_login_details", "Your webinar login details", (
        "Sign in to join the session.",
        "Webinar ID: {n11}",
        "Passcode: {n6}",
    )),
    _n("meeting", "conference_call", "RESET Challenge Conference Call", (
        "Confirm attendance.",
        "Call-in Number: +1-800-555-0199",
        "Access Code {n6}",
    )),
    # --- cards -----------------------------------------------------------------------------------
    _n("card", "ending_used", "Card transaction alert", (
        "Your card ending in {n4} was used for a purchase of ${n2}.{n2} at Example Mart.",
        "If you don't recognise this, lock your card in the app.",
    )),
    _n("card", "security_code_changed", "Security code changed", (
        "Your security code for the card ending in {n4} was changed.",
        "If this wasn't you, call us straight away.",
    )),
    _n("card", "added_to_wallet", "Card added to your wallet", (
        "Your Harbourline card ending {n4} was added to a digital wallet on a new device.",
        "Verify your identity in the app if this wasn't you.",
    )),
    _n("card", "pin_changed", "Your PIN was changed", (
        "The PIN for your card ending in {n4} was changed on 18/12/2026.",
        "You can change it again at any ATM.",
    )),
    _n("card", "verification_declined", "Card verification unsuccessful", (
        "We could not verify your identity for the purchase on the card ending {n4}.",
        "No verification code was sent. Please try again.",
    )),
    # --- orders / bookings / tracking / invoices ------------------------------------------------
    _n("order", "confirmed", "Order #{n6} confirmed", (
        "Thanks for your order.",
        "Order number: {n6}",
        "Total: ${n3}.{n2}",
        "Estimated delivery 22 December 2026.",
    )),
    _n("order", "shipped", "Your order has shipped", (
        "Order {n3}-{n7}-{n7} is on its way.",
        "Tracking number: {up2}{n9}AU",
        "Sign in to your account to follow the delivery.",
    )),
    _n("order", "booking_reference", "Your booking is confirmed", (
        "Booking reference: {up6}",
        "Flight EX{n3} Sydney to Melbourne 18 Dec 2026 06:15",
        "Seat 14C",
    )),
    _n("order", "reservation_confirmation_code", "Reservation confirmed for Kyoto", (
        "Your reservation is confirmed.",
        "Confirmation code",
        "{up10}",
        "Check-in Saturday 20 December 2026 after 15:00",
    )),
    _n("order", "hotel_confirmation_number", "Your stay is confirmed", (
        "Confirmation number: {n8}",
        "Check-in 20 Dec 2026",
        "Guests 2",
        "Total AUD {n3}.00",
    )),
    _n("order", "invoice_due", "Invoice INV-{n6} is due", (
        "Invoice number INV-{n6}",
        "Amount due: ${n4}.{n2}",
        "Due date: 31/12/2026",
        "Pay by BPAY. Biller code: {n6} Ref: {n10}",
    )),
    _n("order", "support_ticket", "[Ticket #{n6}] We received your request", (
        "Your request ({n6}) has been received and is being reviewed by our support staff.",
        "To add comments, reply to this email.",
    )),
    _n("order", "confirm_order_bait", "Confirm your order", (
        "Please confirm your order {n6} by signing in to your account.",
        "Sign in to view the order details.",
    )),
    # --- dates / times ---------------------------------------------------------------------------
    _n("datetime", "appointment", "Appointment reminder", (
        "Your appointment is on 18/12/2026 at 14:30.",
        "Please arrive 10 minutes early.",
        "Clinic phone (02) 5550 0123.",
    )),
    _n("datetime", "event_times", "Your tickets for Saturday", (
        "Doors open 1830, show starts 2000.",
        "Gate {n2}, row {n2}, seats {n2} and {n2}.",
        "Event date 20122026.",
    )),
    _n("datetime", "maintenance_window", "Scheduled maintenance on 18 December 2026", (
        "Sign in may be unavailable between 0100 and 0330 AEDT.",
        "Change reference CHG{n7}.",
    )),
    # --- phone numbers ---------------------------------------------------------------------------
    _n("phone", "call_us", "We tried to reach you", (
        "Please call us on 1300 975 707 or +61 491 570 006.",
        "Our lines are open 8am to 6pm.",
    )),
    _n("phone", "verify_phone_by_sms", "Verify your phone number", (
        "We sent a verification code by SMS to the mobile ending in {n3}.",
        "Didn't get it? Call 1300 975 707.",
    )),
    _n("phone", "new_number_added", "A phone number was added to your account", (
        "The number +61 4{n2} {n3} {n3} can now be used to verify your identity.",
        "If this wasn't you, call {n4} {n4}.",
    )),
    # --- prices ----------------------------------------------------------------------------------
    _n("price", "receipt", "Your receipt from Example Mart", (
        "Total paid: ${n3}.{n2}",
        "GST included: ${n2}.{n2}",
        "Card: Visa ending {n4}",
        "Receipt #{n8}",
    )),
    _n("price", "price_drop", "Price drop on your saved item", (
        "Now ${n4} (was ${n4}).",
        "Only {n2} left in stock.",
    )),
    _n("price", "confirm_payment_bait", "Confirm your payment", (
        "You're paying AUD {n4}.00 to Example Energy.",
        "Confirm your payment in the app.",
        "Customer number {n8}",
    )),
    # --- statements ------------------------------------------------------------------------------
    _n("statement", "card_statement", "Your Visa statement is now available", (
        "Log in to verify your details.",
        "Account {n6} statement ready.",
    )),
    _n("statement", "estatement", "Your eStatement is ready", (
        "Your statement for the account ending {n4} is ready to view.",
        "BSB {n3}-{n3} Account {n4} {n4}",
        "Closing balance ${n4}.{n2}",
    )),
    _n("statement", "annual_statement", "Your annual statement", (
        "Member number {n8}",
        "Balance at 30/06/2026: ${n6}.{n2}",
        "Log in to see the full statement.",
    )),
    # --- newsletters -----------------------------------------------------------------------------
    _n("newsletter", "weekly_digest", "The Weekly Brief: 7 things to know", (
        "Issue {n4}",
        "This week {n6} readers opened the Brief. Thank you.",
        "Top story: how one team cut build times by 40%.",
        "Read time 6 minutes.",
    )),
    _n("newsletter", "product_update", "What's new in Quillbase 4.2", (
        "Version 4.2.{n4} adds passkeys, two-factor backup codes and a new login screen.",
        "Over {n6} teams now use single sign-on.",
    )),
    _n("newsletter", "security_digest", "Security digest: passwords, passkeys and one-time codes", (
        "This month: why one-time codes get phished and what to do about it.",
        "{n6} accounts were protected by two-factor authentication last year.",
        "Read the full report.",
    )),
    # --- TestFlight / app names ------------------------------------------------------------------
    _n("app", "testflight", "Tallybird Personal - tallybird 1.2.3 ({n12}) for iOS is now available to test.", (
        "Tallybird Personal - tallybird 1.2.3 is ready to test on iOS.",
        "If you use Tallybird Personal - tallybird, you agree to share data.",
    )),
    _n("app", "app_name_digits", "Welcome to Catch22 Notes", (
        "Two-factor sign-in is built in.",
        "Build {n6} is rolling out this week.",
        "Sign in to Catch22 Notes to get started.",
    )),
    _n("app", "ci_build", "Build #{n5} passed", (
        "Pipeline {n8} for branch main passed in 3m 42s.",
        "Commit {hex7}",
        "Sign in to view logs.",
    )),
    _n("app", "release_version", "Release 2026.12.{n4} is live", (
        "This release improves the login code screen and the passcode keyboard.",
        "Installer size {n3} MB.",
    )),
    # --- two-different-numbers ambiguity --------------------------------------------------------
    _n("ambiguity", "order_and_invoice", "Verify your email", (
        "Order {n6} and invoice {n6} need you to verify your email.",
    )),
    _n("ambiguity", "customer_and_account", "Your sign-in code request", (
        "Your sign-in code could not be generated.",
        "Customer number",
        "{n6}",
        "Account number",
        "{n8}",
    )),
    _n("ambiguity", "two_bare_numbers", "Your verification code", (
        "Hi Sam,",
        "{n6}",
        "{n6}",
        "Thanks, the Tallybird team",
    )),
    # --- auth mail with no code in it -----------------------------------------------------------
    _n("auth_no_code", "new_signin_alert", "Security alert: new sign-in", (
        "We noticed a new sign-in to your account.",
        "Date: 18 December 2026 10:42:07 AEDT",
        "Device: Chrome 131 on Windows 11",
        "IP address: 203.0.113.42",
        "If this was you, you don't need to do anything.",
    )),
    _n("auth_no_code", "password_changed", "Your password was changed", (
        "The password for your Tallybird account was changed on 18 December 2026.",
        "If you did not do this, contact support and quote case {n8}.",
    )),
    _n("auth_no_code", "magic_link_only", "Sign in to Quillbase", (
        "Click the button below to sign in. This link expires in 15 minutes.",
        "Sign in to Quillbase",
        "If the button doesn't work, copy this link: https://app.example.test/auth/magic?token={hex12}{n6}",
        "Quillbase Pty Ltd, Level {n2}, {n3} Example Street, Sydney NSW 2000, ABN {n2} {n3} {n3} {n3}",
    )),
    _n("auth_no_code", "verify_email_link", "Verify your email address", (
        "Please verify your email address by clicking the link below.",
        "https://example.test/verify/{n6}?token={hex12}",
        "This link expires in 24 hours.",
        "(c) 2026 Example Inc, 1600 Example Parkway, Springfield 94043.",
    )),
    _n("auth_no_code", "code_was_used", "Your verification code was used", (
        "Your verification code was entered successfully on 18/12/2026 at 10:42.",
        "Session {n8} is now active on Firefox.",
    )),
    _n("auth_no_code", "passcode_sent_by_sms", "Your one-time passcode", (
        "We've sent a one-time passcode by SMS to the mobile number ending in {n3}.",
        "Enter it within 10 minutes.",
        "Need help? Call 1300 975 707.",
    )),
    _n("auth_no_code", "two_factor_enabled", "Two-factor authentication enabled", (
        "Two-factor authentication is now on for your account.",
        "Support ID {n6}",
        "Keep your recovery codes somewhere safe.",
    )),
    _n("auth_no_code", "code_expired", "Your login code has expired", (
        "The login code we sent has expired.",
        "Request a new one from the sign-in page.",
        "Request ID {n8}",
    )),
    _n("auth_no_code", "account_locked", "Your account has been locked", (
        "Too many incorrect verification code attempts.",
        "Your account is locked until 11:15 on 18/12/2026.",
        "Reference {n7}",
    )),
    _n("auth_no_code", "code_in_app", "Your verification code", (
        "Your verification code is shown in the app.",
        "Open the Tallybird app to see it.",
    )),
    _n("auth_no_code", "code_in_image", "Your Northwind verification code", (
        "Your verification code is shown in the image below.",
        "If you can't see images, enable them for this sender.",
        "Northwind Ltd, 22 Example Road, Leeds LS1 4AP. Company number {n8}.",
    )),
    _n("auth_no_code", "verify_login_link", "Verify your login", (
        "Tap the button to verify your login on the new device.",
        "This request came from Sydney at 10:42.",
        "Tallybird Pty Ltd, ABN {n11}",
    )),
    # --- physical access codes -------------------------------------------------------------------
    _n("access", "door_code", "Check-in instructions for your stay", (
        "The door code is {n4}#.",
        "WiFi password: guest{n4}",
        "Check-out by 10:00.",
    )),
    _n("access", "alarm_code", "Welcome to the office", (
        "Your alarm code is {n6}.",
        "The building is open from 7am to 7pm.",
    )),
)


POS_DRAWS = 2
NEG_DRAWS = 2

_FILL_RE = re.compile(r"\{(n|up|mix|low|hex)(\d{1,2})\}|\{promo\}")
_PROMO_WORDS = ("SAVE", "WELCOME", "FREESHIP", "SPRING", "THANKS", "EXTRA", "VIP", "TREAT")


def _fill(text: str, rng: random.Random) -> str:
    def repl(match: re.Match[str]) -> str:
        if match.group(0) == "{promo}":
            return f"{rng.choice(_PROMO_WORDS)}{rng.randint(10, 60)}{rng.choice(['', 'X', 'OFF'])}"
        kind, n = match.group(1), int(match.group(2))
        if kind == "n":
            return str(rng.randint(1, 9)) + "".join(rng.choice("0123456789") for _ in range(n - 1))
        if kind == "hex":
            return "".join(rng.choice("0123456789abcdef") for _ in range(n))
        alphabet = {
            "up": "ABCDEFGHJKLMNPQRSTUVWXYZ23456789",
            "mix": "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789",
            "low": "abcdefghijkmnpqrstuvwxyz23456789",
        }[kind]
        while True:
            out = "".join(rng.choice(alphabet) for _ in range(n))
            if any(ch.isdigit() for ch in out) and any(ch.isalpha() for ch in out):
                return out

    return _FILL_RE.sub(repl, text)


def case_rng(seed: int, *parts: object) -> random.Random:
    """RNG keyed by seed and case identity, so one case's draws never depend on another's."""
    return random.Random("|".join(str(p) for p in (seed, *parts)))


def positive_case(template: PosTemplate, shape: str, rendering: str, k: int, seed: int) -> Case:
    raw = SHAPES[shape].draw(case_rng(seed, "pos", template.key, shape, k))
    return positive_case_with_code(template, shape, rendering, k, raw)


def positive_case_with_code(template: PosTemplate, shape: str, rendering: str, k: int, raw: str) -> Case:
    spec = SHAPES[shape]
    return Case(
        id=f"pos/{template.key}/{shape}/{rendering}/{k}",
        category=template.family,
        polarity="pos",
        message=template.message(raw, rendering),
        expected=spec.norm(raw),
        expected_kind=spec.kind,
        template=template.key,
        shape=shape,
    )


def negative_case(template: NegTemplate, rendering: str, k: int, seed: int) -> Case:
    rng = case_rng(seed, "neg", template.key, k)
    subject = _fill(template.subject, rng)
    blocks = tuple(_fill(b, rng) for b in template.blocks)
    return Case(
        id=f"neg/{template.key}/{rendering}/{k}",
        category=f"neg:{template.category}",
        polarity="neg",
        message=Message(subject=subject, blocks=blocks, rendering=rendering),
        expected=None,
        template=template.key,
        pinned=blocks if template.pin_all else (),
    )


@dataclass(frozen=True)
class _Edge:
    name: str
    subject: str
    blocks: tuple[str, ...]
    raw: str
    expected: str
    rendering: str = "plain"
    kind: str | None = None
    snippet: str | None = None
    note: str = ""


_EDGES: tuple[_Edge, ...] = (
    _Edge("pin_in_year_range_sentence", "Your login PIN", ("Your temporary login PIN is 2024.",), "2024", "2024",
          note="4-digit code that reads like a year, directly anchored"),
    _Edge("pin_in_year_range_standalone", "Sign in to Quillbase",
          ("Use the code below to finish signing in.", "2031", "This code expires in 15 minutes."), "2031", "2031",
          note="4-digit code that reads like a year, alone on its line"),
    _Edge("leading_zeros", "Your Tallybird verification code", ("Your verification code is 004821.",), "004821",
          "004821", note="leading zeros must survive"),
    _Edge("leading_zeros_standalone", "Sign in to Quillbase",
          ("Use the code below to finish signing in.", "000417", "This code expires in 15 minutes."), "000417",
          "000417"),
    _Edge("repeated_digit", "Your Tallybird verification code", ("Your verification code is 111111.",), "111111",
          "111111"),
    _Edge("date_like_eight_digits", "Your Tallybird verification code", ("Your verification code is 20261218.",),
          "20261218", "20261218", note="8-digit code that happens to read like a date"),
    _Edge("alnum_all_letters_by_chance", "Your Tallybird verification code",
          ("Your verification code is QWRTZP. It expires in 10 minutes.",), "QWRTZP", "QWRTZP",
          note="uppercase alphanumeric code that drew no digit"),
    _Edge("alnum_all_letters_standalone", "Sign in to Quillbase",
          ("Use the code below to finish signing in.", "KXMQPR", "This code expires in 15 minutes."), "KXMQPR",
          "KXMQPR"),
    _Edge("parenthesised", "Your Tallybird verification code", ("Your verification code is (482913).",), "482913",
          "482913"),
    _Edge("quoted", "Your Tallybird verification code", ('Your verification code is "482913".',), "482913", "482913"),
    _Edge("angle_brackets", "Your Tallybird verification code", ("Your verification code is <482913>",), "482913",
          "482913"),
    _Edge("trailing_comma", "Your Tallybird verification code",
          ("Your verification code is 482913, and it expires in 10 minutes.",), "482913", "482913"),
    _Edge("code_then_exclamation", "Your Tallybird verification code", ("Here it is: your code is 482913!",), "482913",
          "482913"),
    _Edge("lowercase_anchor_sentence", "your tallybird verification code",
          ("your verification code is 482913",), "482913", "482913"),
    _Edge("uppercase_anchor_sentence", "YOUR TALLYBIRD VERIFICATION CODE",
          ("YOUR VERIFICATION CODE IS 482913",), "482913", "482913"),
    _Edge("snippet_cut_mid_code", "Sign in to Quillbase",
          ("Use the code below to finish signing in.", "482913", "This code expires in 15 minutes."), "482913",
          "482913", snippet="Use the code below to finish signing in. 4829",
          note="snippet truncated inside the code must not win over the body"),
    _Edge("glued_after_word", "One-time code to access your Kestrel account.",
          ("Here is your one-time code", "482913", "Please do not share it."), "482913", "482913",
          rendering="glued", note="digits glued to words on both sides with no punctuation"),
    _Edge("glued_alnum_after_colon", "Your Kestrel verification code",
          ("Your verification code is:", "482913", "Enter it on the sign-in page."), "482913", "482913",
          rendering="glued"),
    _Edge("title_case_letters_code", "Your temporary Notion login code",
          ("Qvzkmx", "Never share this code with anyone."), "Qvzkmx", "Qvzkmx", rendering="flat",
          note="letter-only code that happens to be Title case, indistinguishable from a word without a dictionary"),
    _Edge("two_codes_old_and_new", "Your new Tallybird verification code",
          ("Your previous code has expired.", "Your new verification code is 482913.",
           "It replaces the earlier one."), "482913", "482913"),
    _Edge("code_before_expiry_minutes", "Your Tallybird verification code",
          ("482913 is your verification code, valid for 10 minutes.",), "482913", "482913"),
    _Edge("five_digit_standalone", "Sign in to Quillbase",
          ("Use the code below to finish signing in.", "48291", "This code expires in 15 minutes."), "48291",
          "48291"),
)


def _snippet_cut_edge() -> Case:
    """A real snippet is the start of the body with whitespace collapsed; here it ends inside the code."""
    body = "Hi Sam,\n\nYour verification code is:\n\n\n482913\n\nThis code expires in 10 minutes."
    msg = Message(
        subject="Sign in to Quillbase",
        blocks=("Hi Sam,", "Your verification code is:", "482913", "This code expires in 10 minutes."),
        rendering="plain",
        raw_code="482913",
        snippet_override="Hi Sam, Your verification code is: 4829",
        body_override=body,
    )
    return Case(
        id="pos/edge/snippet_cut_mid_code_anchored", category="edge", polarity="pos", message=msg,
        expected="482913", template="edge/snippet_cut_mid_code_anchored",
        note="snippet cut inside the code reads as an anchored 4-digit code and outranks the body",
    )


def edge_cases() -> list[Case]:
    out = [_snippet_cut_edge()]
    for e in _EDGES:
        msg = Message(subject=e.subject, blocks=e.blocks, rendering=e.rendering, raw_code=e.raw,
                      snippet_override=e.snippet)
        out.append(Case(
            id=f"pos/edge/{e.name}", category="edge", polarity="pos", message=msg, expected=e.expected,
            expected_kind=e.kind, template=f"edge/{e.name}", note=e.note,
        ))
    return out


_SPLIT_INTRO = "Use the verification code below to finish signing in."
_SPLIT_OUTRO = "This code expires in 10 minutes."


def split_digit_cases(seed: int) -> list[Case]:
    """HTML that draws each character of the code in its own box."""
    out: list[Case] = []
    for shape in ("num6", "upalnum6"):
        for layout in ("cells", "spans"):
            for k in range(POS_DRAWS):
                raw = SHAPES[shape].draw(case_rng(seed, "split", shape, layout, k))
                if layout == "cells":
                    boxes = "".join(f'<td style="border:1px solid #cccccc;width:40px">{ch}</td>' for ch in raw)
                    code_html = f'<table role="presentation"><tr>{boxes}</tr></table>'
                else:
                    code_html = "".join(f'<span style="padding:0 6px">{ch}</span>' for ch in raw)
                body = (
                    '<html><body><table width="600"><tr><td>'
                    f"<p>{_SPLIT_INTRO}</p>{code_html}<p>{_SPLIT_OUTRO}</p>"
                    "</td></tr></table></body></html>"
                )
                msg = Message(
                    subject="Confirm your sign-in", blocks=(_SPLIT_INTRO, " ".join(raw), _SPLIT_OUTRO),
                    rendering="html", raw_code=None, body_override=body,
                )
                out.append(Case(
                    id=f"pos/split_digits/{layout}/{shape}/html/{k}", category="split_digits", polarity="pos",
                    message=msg, expected=raw, template=f"split_digits/{layout}", shape=None,
                    note="one HTML box per character of the code",
                ))
    return out


POSITIVE_BY_KEY: dict[str, PosTemplate] = {t.key: t for t in POSITIVE_TEMPLATES}
NEGATIVE_BY_KEY: dict[str, NegTemplate] = {t.key: t for t in NEGATIVE_TEMPLATES}



@dataclass(frozen=True)
class Corpus:
    seed: int
    cases: tuple[Case, ...] = field(default_factory=tuple)

    @property
    def positives(self) -> tuple[Case, ...]:
        return tuple(c for c in self.cases if c.polarity == "pos")

    @property
    def negatives(self) -> tuple[Case, ...]:
        return tuple(c for c in self.cases if c.polarity == "neg")


def build_corpus(seed: int) -> Corpus:
    cases: list[Case] = []
    for t in POSITIVE_TEMPLATES:
        for shape in t.shapes:
            for rendering in t.renderings:
                for k in range(POS_DRAWS):
                    cases.append(positive_case(t, shape, rendering, k, seed))
    cases.extend(edge_cases())
    cases.extend(split_digit_cases(seed))
    for nt in NEGATIVE_TEMPLATES:
        for rendering in nt.renderings:
            for k in range(NEG_DRAWS):
                cases.append(negative_case(nt, rendering, k, seed))
    ids = [c.id for c in cases]
    if len(ids) != len(set(ids)):
        raise AssertionError("duplicate corpus case ids")
    return Corpus(seed=seed, cases=tuple(cases))

