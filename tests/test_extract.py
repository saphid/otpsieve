"""Extraction regressions. Every value here is invented; no real mail is used anywhere in this repo."""

from __future__ import annotations

import unittest

from otpsieve import extract_otp_codes, html_to_text


class TestExtraction(unittest.TestCase):
    def test_numeric_4_to_8_digit_codes(self) -> None:
        r4 = extract_otp_codes("Your login PIN", "", "Your temporary login PIN is 4921.")
        self.assertEqual(r4["code"], "4921")
        self.assertEqual(r4["raw_code"], "4921")
        self.assertEqual(r4["confidence"], "high")

        r6 = extract_otp_codes("Verification code 839201", "", "Use this code to verify your account.")
        self.assertEqual(r6["code"], "839201")
        self.assertEqual(r6["confidence"], "high")

        r8 = extract_otp_codes("Security code", "", "Enter this one-time passcode: 91827364")
        self.assertEqual(r8["code"], "91827364")
        self.assertEqual(r8["confidence"], "high")

    def test_spaced_hyphenated_and_prefixed_codes(self) -> None:
        rh = extract_otp_codes("Sign-in code", "", "Your sign-in code is 123-456. Valid for 10 minutes.")
        self.assertEqual(rh["code"], "123456")
        self.assertEqual(rh["raw_code"], "123-456")

        rs = extract_otp_codes("Slack confirmation code: 482 910", "", "")
        self.assertEqual(rs["code"], "482910")
        self.assertEqual(rs["raw_code"], "482 910")

        r_single = extract_otp_codes("Your verification code", "", "Your verification code is:\n4 8 2 9 1 0\n")
        self.assertEqual(r_single["code"], "482910")
        self.assertEqual(r_single["raw_code"], "4 8 2 9 1 0")

        rg = extract_otp_codes("Google verification code", "", "G-741852 is your Google verification code.")
        self.assertEqual(rg["code"], "741852")
        self.assertEqual(rg["raw_code"], "G-741852")
        self.assertEqual(rg["confidence"], "high")

        r_svc = extract_otp_codes("482910 is your Linear code", "", "")
        self.assertEqual(r_svc["code"], "482910")
        self.assertEqual(r_svc["confidence"], "high")

        r_bare = extract_otp_codes("Sign in to Notion", "", "Code: 604-912\nValid for 15 minutes.")
        self.assertEqual(r_bare["code"], "604912")
        self.assertEqual(r_bare["raw_code"], "604-912")

    def test_match_id_prefixed_codes(self) -> None:
        # Some identity providers prefix the code with a short match ID ("Q2468-") that the sign-in
        # page already shows, so only the six digits after it are typed.
        body = (
            "Please use the following verification code: Q2468-135790 You can only use it once "
            "and it will expire after 10min. If you did not request this, please ignore this email."
        )
        rl = extract_otp_codes("Verify your identity", "", body)
        self.assertEqual(rl["code"], "135790")
        self.assertEqual(rl["raw_code"], "Q2468-135790")
        self.assertEqual(rl["confidence"], "high")

        rd = extract_otp_codes("Your sign-in code", "", "Your sign-in code is 8024-617253.")
        self.assertEqual(rd["code"], "617253")
        self.assertEqual(rd["raw_code"], "8024-617253")

        r_compact = extract_otp_codes("Verify", "", "Verification code:Q2468-135790")
        self.assertEqual(r_compact["code"], "135790")

        # A real match-ID code still beats a bare "<word> code:" footer.
        r_subject = extract_otp_codes(
            "Your verification code is Q2468-135790", "", "Enter it on the sign-in page.\n\nClient code: 4829"
        )
        self.assertEqual(r_subject["code"], "135790")

        # Only a named code anchor before the token reads the shape. A match-ID shaped "Company code:"
        # footer, or a number before the anchor, must not replace the real code.
        for subject, text, want in (
            ("Your verification code is 482913", "Enter 482913 to sign in.\n\nCompany code: 8024-617253", "482913"),
            ("Sign in", "Your verification code is 482913.\n\nCompany code: 8024-617253", "482913"),
            ("Sign in", "Your verification code is K7M9P2X4.\n\nCompany code: 8024-617253", "K7M9P2X4"),
            ("Your verification code", "Use the code below to finish signing in.\n\n739104\n\nCompany code: 8024-617253", "739104"),
            ("Verify your email", "Enter the code below on the verification page: 482913.\n\nCompany code: 8024-617253", "482913"),
            ("Sign in", "Helpdesk 1800-555123 - 482913 is your code.", "482913"),
            ("Sign in", "Case Q2468-135790 \u2014 482913 is your passcode.", "482913"),
            ("Re: PIN-2026-041234", "Your verification code is 482913.", "482913"),
            ("Sign in", "482913 is your verification code.\nBuild OTP-2026-041234", "482913"),
            ("Account notice", "Your verification code for Acme is 482913\nOrder 8024-617253", "482913"),
            ("Account notice", "Your verification code for Acme is 482913\nRef q2468-135790", "482913"),
            ("Account notice", "Your verification code for your q2468-135790 Acme web code is 482913", "482913"),
            # Only an unspaced hyphen joins the two parts, so nearby numbers stay separate.
            ("Sign in", "Order 4829 - 135790 is your verification code.", "135790"),
            ("Your login PIN", "Your login PIN is 4829 - 987654 is your ticket.", "4829"),
        ):
            self.assertEqual(extract_otp_codes(subject, "", text)["code"], want, text)

        # Without a code anchor the same shape is an order, phone or reference number, even on its
        # own line in an auth mail.
        for subject, text in (
            ("Your order has shipped", "Order Q2468-135790 is on its way."),
            ("Verify your email", "Call us on 1300-246813 if you need help.\nVerify your email to continue."),
            ("Verify your identity", "Your verification code:\nQ2468-135790-77"),
            ("Verify your identity", "Your verification code:\nq2468-135790"),
            ("Your verification code", "Use the code below to finish signing in.\n\n8024-617253\n"),
            ("Verify your email", "Helpdesk 1800-555123 - your verification code is below."),
            ("Log ready", "Attached: auth-otp-2026-041234.log"),
        ):
            self.assertIsNone(extract_otp_codes(subject, "", text)["code"], text)

    def test_uppercase_alphanumeric_codes_and_standalone_line(self) -> None:
        ra = extract_otp_codes(
            "Stripe verification",
            "",
            "Your one-time verification code is K7M9P2X4. Do not share it.",
        )
        self.assertEqual(ra["code"], "K7M9P2X4")
        self.assertEqual(ra["raw_code"], "K7M9P2X4")

        ra_hyph = extract_otp_codes(
            "Verify your login",
            "",
            "Use this authentication code: AB12-CD34",
        )
        self.assertEqual(ra_hyph["code"], "AB12CD34")
        self.assertEqual(ra_hyph["raw_code"], "AB12-CD34")

        # Standalone code line in an auth email with noisy footer
        standalone = extract_otp_codes(
            "Confirm your sign-in",
            "",
            (
                "Hi Sam,\n\n"
                "Use the verification code below to finish signing in.\n\n"
                "**739104**\n\n"
                "This code expires in 10 minutes.\n"
                "Need help? Call 555-1234 or (02) 5550 4567.\n"
                "© 2026 Acme Corp, 1600 Amphitheatre Pkwy, Mountain View CA 94043.\n"
                "Order #887766 | Total: $1234.00 | Color: #445566"
            ),
        )
        self.assertEqual(standalone["code"], "739104")
        self.assertEqual([c["code"] for c in standalone["candidates"]], ["739104"])

    def test_lowercase_mixed_alnum_codes_notion_style(self) -> None:
        # Notion workspace-deletion mail (17 Dec 2026): lowercase code on its own line.
        rn = extract_otp_codes(
            "Your code to verify your workspace deletion",
            "",
            "Your code to verify your workspace deletion\nq4vzkm\n",
        )
        self.assertEqual(rn["code"], "q4vzkm")
        self.assertEqual(rn["raw_code"], "q4vzkm")
        self.assertEqual(rn["confidence"], "high")

        # Standalone line in an auth email, case preserved.
        rs = extract_otp_codes("Sign in to Acme", "", "Use the code below to finish signing in.\n\nx7Kp2m\n")
        self.assertEqual(rs["code"], "x7Kp2m")

        # Bare "Code:" label.
        rb = extract_otp_codes("Sign in to Notion", "", "Code: ab12cd")
        self.assertEqual(rb["code"], "ab12cd")

        # Uppercase-only path unchanged (still normalised).
        self.assertEqual(extract_otp_codes("Verification", "", "Your verification code is AB12-CD34")["code"], "AB12CD34")

    def test_lowercase_tokens_without_digits_or_context_rejected(self) -> None:
        # Plain words after an anchor never become codes.
        self.assertIsNone(extract_otp_codes("Sign in", "", "Your code expires shortly.\nthanks\n")["code"])
        # Lowercase digit+letter tokens with no auth context stay ignored.
        self.assertIsNone(extract_otp_codes("Newsletter", "", "Read more\nhtml5up\nab12cd\n")["code"])
        # Promo-code modifier still blocks mixed-case tokens.
        self.assertIsNone(extract_otp_codes("Sale", "", "Use promo code: save20x today")["code"])
        # Blocklisted technical tokens stay blocked in lowercase too.
        self.assertIsNone(extract_otp_codes("Verify your email", "", "Your code is sha256")["code"])

    def test_recall_patterns_from_mailbox_audit(self) -> None:
        # Synthetic replicas of real sender layouts found missing in the Dec 2026 mailbox audit.
        cases = [
            ("Facebook", "31415926 is your Facebook account recovery code", "Hi Sam,", "31415926"),
            ("Steam", "Your Steam account: Access from new web or mobile device",
             "Here is the Steam Guard code you need to access your account: Login Code F7KQ2 If this wasn't you", "F7KQ2"),
            ("Portal", "Candidate Portal Access Code",
             "Hello Sam, Enter the code below to access your Candidate Portal: 482913 This code expires in 5 minutes.",
             "482913"),
            ("Stake", "Please verify your email",
             "Alternatively, manually enter this code into Stake: 572049 If you did not sign up", "572049"),
            ("Greenhouse", "Security code for your application to Flex",
             "Copy and paste this code into the security code field on your application: 83920174 After you enter",
             "83920174"),
            ("PrimeVideo", "Amazon password assistance",
             "To authenticate, please use the following One Time Password (OTP): 660192 Don't share this OTP.",
             "660192"),
            ("Notion subject", "Your temporary Notion login code", "KXM4QP Never share this code with anyone.", "KXM4QP"),
            ("AliExpress", "Your AliExpress verification code",
             "Please enter the 6-digit code below on the email verification page: 304958 Remember, beware of scams",
             "304958"),
            ("Steam computer", "Your Steam account: Access from new computer",
             "To complete this process, enter the following special access code into the Steam Guard window "
             "to log in again: 7F3K9 Thanks for helping us", "7F3K9"),
            ("Notion camel", "Your temporary Notion login code", "QvZkmx Never share this code with anyone.", "QvZkmx"),
            ("Greenhouse fenced", "Here's your MyGreenhouse security code",
             "Hi SAM, Your security code is: ******** pqowzmvt ******** Enter this code on the site.", "pqowzmvt"),
            ("Linear", "Login for Linear",
             "If you can't click on the link, you can also copy the verification code into your browser: K482WXQZPA",
             "K482WXQZPA"),
            ("ING", "Here's your security code", "Hi Alexander, This is your security code as requested: 774512.", "774512"),
            ("Backblaze", "Backblaze Authentication",
             "Backblaze Authorization Code: 551029 Code expires in 10 minutes.", "551029"),
            ("IKEA", "One-time code to access your IKEA account.",
             "Enter the six-digits in the view where you requested the IKEA One-time code.583920Please do not share",
             "583920"),
            ("Mojang", "Mojang Account Migration Verification Code",
             "To migrate, enter the code in the migration window: QWRTZPL The code is valid for 30 minutes", "QWRTZPL"),
            ("Notion words", "Your temporary Notion login code is", "zuro-kip-vetla-mosk", "zuro-kip-vetla-mosk"),
            ("Notion letters", "Your code to verify your workspace deletion", "QvzKmx", "QvzKmx"),
            ("MyGreenhouse", "Here's your MyGreenhouse security code",
             "Hi SAM, Your security code is:\n********\nqmvbtzra\n********\nEnter this code on the site.", "qmvbtzra"),
            ("Disney+", "Your one-time passcode for Disney+",
             "Use this passcode to verify the email address associated with your MyDisney account. "
             "It will expire in 15 minutes. 418273 If you did not make this request, contact us. "
             "Disney, 500 South Buena Vista Street, Burbank, CA 91521.", "418273"),
        ]
        for name, subject, body, want in cases:
            with self.subTest(name):
                self.assertEqual(extract_otp_codes(subject, "", body)["code"], want)

    def test_shadow_found_misses(self) -> None:
        # Real templates the shadow scorer flagged (codes and names invented).
        for subject, body, want in (
            ("Humble Bundle account protection",
             "Someone is trying to access your Humble Bundle account. If this is you, please enter the following code "
             "into your browser: QHFKXWT\nIf it was not you, reset your password.", "QHFKXWT"),
            ("Login for Linear", "To login to Linear, copy the verification code into your browser: KQZMWTRPLX", "KQZMWTRPLX"),
            ("Changes to your account",
             "To complete this process, enter the following special access code into the security dialog: 482913\n"
             "Read this guide about account security.", "482913"),
            ("Your Steam account: Access from new computer",
             "To complete the login, enter the following special access code into the authorization dialog in the "
             "Steam Client before trying to log in again: FGWWC\nIf you did not attempt this, change your password.", "FGWWC"),
            ("Please verify your email with Stake",
             "Please verify your email address by entering the following pin when prompted.\n48291\n(this code is valid for 10mins)",
             "48291"),
            ("Nexus Mods Verification Code",
             "Please enter the code below on the registration page: 4829\nWe look forward to you joining.", "4829"),
            ("Verify your email", "You can also enter this code on the verification page: 4829\nThanks", "4829"),
            ("Account Registration",
             "Please use the confirmation code below to complete the registration.\nConfirmation Code: QHFKXWTB\n"
             "Please use the code to activate your account within one hour.", "QHFKXWTB"),
            ("Email Confirmation",
             "CONFIRM YOUR BLUESKY EMAIL\nConfirmation code: QHFKX-WTBZM\nTo confirm this email for your account, "
             "please enter the above code in the app.", "QHFKXWTBZM"),
            ("SMS with +61400000000", "Use 4829137 as Microsoft account security code", "4829137"),
            ("Use 4829137561 to log in to Instagram",
             "To get back on Instagram, use this code in the app: 4829137561\nDon't share this code with anyone.", "4829137561"),
            ("Your one-time password",
             "Your One Time Password (OTP) for the payment to the account ending 4821 is 482913.\nCall 1300 975 707.", "482913"),
            ("Verify your email", "Please enter this code on the verification page: _482913_", "482913"),
        ):
            with self.subTest(subject=subject):
                self.assertEqual(extract_otp_codes(subject, "", body)["code"], want)
        for subject, body in (
            # Booking references, promo and course codes, years and phone numbers stay unanswered.
            ("Your booking confirmation", "Confirmation code: QHFKXW\nYour flight booking and itinerary are below."),
            ("Come learn how to code any app", "Sign up here. Use this code to get in: QHFKXWTB\nSee you there."),
            ("Worry less with 3 free months", "Just visit our site and enter the code: QHFKXWTB before 31 Oct."),
            ("Selina has sent you a greeting", "Please enter the following code into the collection form: 4829137561"),
            ("Your verification code", "Enter the verification code from the page: 2024\nThanks"),
            ("Your verification code", "Enter the verification code sent to your phone: 0412345678"),
            ("Still up to stuff", "Confirm your email. Please enter the following code to join: STUFFNOW"),
            ("Your account", "Enter the following access code: QHFKXWTB\nThe link is above."),
            # Second review: "as ... code", vouchers next to sign-in wording, labels before numbers, key slices.
            ("Invoice #9921", "Please include 847291 as your payment reference code so we can match your transfer."),
            ("Account security tips", "Never use 1234 as your PIN or 1995 as your passcode."),
            ("Tax filing reminder", "Please enter 2025 as the tax code on line 4."),
            ("Reservation confirmed", "Your stay is confirmed!\nConfirmation code: HMABCDEF\nSign in to view check-in instructions."),
            ("Confirm your subscription", "Use the confirmation code below for 20% off!\nConfirmation code: SAVE-NOW\nSign in to redeem."),
            ("Welcome to Acme", "Log in to your account and enter the following code at checkout: EARLY-BIRD"),
            ("Your one-time password", "Your one-time password request for card ending in: 4829 has expired."),
            ("Your verification code", "If you did not request a verification code, contact support: 1800555123"),
            ("Confirm your account", "We sent a confirmation code to your number: 4155550192"),
            ("Verify your login", "Your verification code could not be sent.\nRequest ID: 4829137561"),
            ("Your verification code", "Enter the verification code below:\nABCDE-FGHIJ-KLMNO"),
            ("Your Steam account: Access from new computer", "Your login code for the Steam Client expired.\nError: FALSE"),
        ):
            with self.subTest(subject=subject):
                self.assertIsNone(extract_otp_codes(subject, "", body)["code"])

    def test_third_review_round(self) -> None:
        # Reproducers from the final Gemini 4 Neon reviews (synthetic).
        for subject, body, want in (
            ("Your security code", "PayPal Support\n\nTo verify your identity, enter the code on the verification page: 482913", "482913"),
            ("Your security code", "iCloud\n\nTo verify your identity, enter the code on the verification page: 482913", "482913"),
            ("Your verification code", "This verification code expires in 24HOURS. Enter on the sign-in page: 482913", "482913"),
            ("Your verification code", "Enter the verification code on your Windows11 device to continue: 482913", "482913"),
            ("Your verification code", "Enter the verification code on the sign-in page (482913). Session 847291.", "482913"),
            ("Your verification code", "Please enter the code below to verify your email: 4829", "4829"),
            ("Your IKEA log-in code", "Your IKEA log-in code.482913Please use it within 10 minutes.", "482913"),
        ):
            with self.subTest(body=body[:40]):
                self.assertEqual(extract_otp_codes(subject, "", body)["code"], want)
        for subject, body in (
            ("Your security code", "ChatGPT\n\nA security code was requested. Check the app."),
            ("Your verification code", "YOUR VERIFICATION CODE EXPIRED AFTER 15MINS."),
            ("Reservation confirmed", "Your stay is confirmed!\nConfirmation code:\nHMABCDEF\nSign in to view check-in instructions."),
            ("Verify your login", "Your verification code could not be sent.\nError code:\nTIMEOUT"),
            ("Reservation confirmed", "Your stay is confirmed!\nConfirmation code: HMK48R\nSign in to view check-in instructions."),
            ("Welcome to Acme", "Log in to your account and enter the following code at checkout: EARLY20"),
            ("Verify your login", "Your verification code could not be sent.\nRequest ID: 48291375"),
            ("Verify your login", "Your verification code could not be sent.\nReason: EXPIRED"),
            ("Confirm your account", "We sent a confirmation code to your number: 48291375"),
            ("Your verification code", "Enter the verification code below:\nAB12C-DE34F-GH56J"),
            ("Your verification code", "Enter the verification code below:\nAB12CD.EF34GH.IJ56KL"),
            ("Account security tips", "Don't use 1234 as your security code or 0000 as your login code."),
        ):
            with self.subTest(body=body[:40]):
                self.assertIsNone(extract_otp_codes(subject, "", body)["code"])

    def test_fourth_review_round(self) -> None:
        page = "\n\nTo verify your identity, enter the code on the verification page: 482913"
        for subject, body in (
            ("Your security code", "OneDrive Support" + page),
            ("Your security code", "QuickBooks Security" + page),
            ("Your verification code", "Enter the verification code on your iPhone16 to continue: 482913"),
            ("Your verification code", "Enter the verification code on your WINDOWS11 device to continue: 482913"),
            ("Your verification code", "Enter the verification code in Office2024 to continue: 482913"),
            ("Your login code", "Your login code is 482913.One-time use only. Support 999888."),
            ("Your verification code", "Your verification code for this request: 482913\n\nSupport ID: 999888"),
            ("Your verification code", "Enter the verification code below to confirm your login request:\n482913"),
            ("Your security code", "Your security code for this session: 482913"),
            ("Your verification code", "Enter this code to verify your phone number:\n482913"),
            ("Your Shop login code", "Your Shop login code is 482913. Enter it at checkout to sign in."),
            ("Your verification code",
             "Enter the code on the verification page: 482913\n\n" + "Company\nSettings\nSecurity\nPrivacy\n" * 140),
        ):
            with self.subTest(body=body[:40]):
                self.assertEqual(extract_otp_codes(subject, "", body)["code"], "482913")
        for subject, body in (
            ("Your verification code", "YOUR VERIFICATION CODE EXPIRED AFTER 2WEEKS."),
            ("Account security tips", "Don\u2019t use 1234 as your security code or 0000 as your login code."),
            ("Account security tips", "You shouldn't use 1234 as your security code."),
            ("Account security tips", "Never use PIN 1234 for your card."),
            ("Verify your login", "Your verification code could not be sent.\nReason code:\nEXPIRED"),
            ("Verify your login", "Your verification code could not be sent.\nCorrelation ID: 48291375"),
            ("Order confirmed", "Thank you for your order!\nConfirmation code:\nHMABCDEF"),
            ("Your verification code", "Enter the verification code below:\nAB12CD34EF.GH56IJ78KL.MN90OP12QR"),
            ("Your verification code was used", "Session 92961083 is now active on Firefox."),
        ):
            with self.subTest(body=body[:40]):
                self.assertIsNone(extract_otp_codes(subject, "", body)["code"])

    def test_html_to_text_is_linear_and_unchanged(self) -> None:
        import time


        self.assertEqual(
            html_to_text('<style>.x{}</style><p>Hi</p><!-- c --><a href="https://a.b/c">Go</a><a href=\'x\'>y</a>'),
            "Hi\n\nGo (https://a.b/c)y",  # what the pre-scanner regexes produced
        )
        for doc in ("<div><!--" * 3000 + "</style>", "<style>" * 4000 + "-->", '<a href="https://x" ' * 1500 + "</a>",
                    '<a href="' * 10000, "<div>" + "<" * 30000):
            started = time.perf_counter()
            html_to_text(doc)
            self.assertLess(time.perf_counter() - started, 0.5, doc[:12])

    def test_review_regressions_brand_units_versions_and_no_colon(self) -> None:
        page = "To verify your identity, enter the code on the {} page: 482913"
        for subject, body in (
            ("Your PayPal security code", "PayPal\n\n" + page.format("verification")),
            ("Your GitHub security code", "GitHub\n\n" + page.format("verification")),
            ("Your verification code", "Enter the verification code (valid for 15min) on the sign-in page: 482913"),
            ("Your verification code", "Enter the verification code on the device approval page for WIN64: 482913"),
            ("Your verification code", "Enter the verification code on the sign-in page for Windows11: 482913"),
        ):
            with self.subTest(body=body[:40]):
                self.assertEqual(extract_otp_codes(subject, "", body)["code"], "482913")
        steam_subject = "Your Steam account: Access from new web or mobile device"
        steam_body = "Here is the Steam Guard code you need to login to account gamer42: K7QX2\n\n"
        for subject, body, want in (
            (steam_subject, steam_body + "Did not request this login code? Support desk 555-0199.", "K7QX2"),
            (steam_subject, steam_body + "Valve, Bellevue 98009", "K7QX2"),
            ("Your Notion login code", "abCdEf\n\nCopy and paste this temporary login code. Notion Labs, San Francisco 94110.", "abCdEf"),
            ("abCdEf is your Notion login code", "abCdEf\n\nEnter this code to sign in.", "abCdEf"),
            ("Your verification code", "Enter the verification code on the sign-in page: AB12CD.\n\nThis code is tied to session 847291.", "AB12CD"),
            ("Your security code", "GitHub\n\nTo verify your identity, enter the code on the verification page: AB12CD", "AB12CD"),
            ("Your verification code", "Enter the verification code on the sign-in page for Windows11: AB12CD", "AB12CD"),
        ):
            with self.subTest(body=body[:40]):
                self.assertEqual(extract_otp_codes(subject, "", body)["code"], want)
        for subject, body in (
            ("Your verification code", "We could not generate your verification code\nThanks"),
            ("Your verification code", "Never share what your verification code is\nThanks"),
            ("Your security code", "PayPal\n\nA security code was requested. Check the app."),
            ("Your verification code", "Your verification code expired after 15mins."),
        ):
            with self.subTest(body=body[:40]):
                self.assertIsNone(extract_otp_codes(subject, "", body)["code"])

    def test_padded_input_stays_fast(self) -> None:
        import time

        for subject, body in (
            ("Your verification code", "code" + " " * 3000 + "x\nThanks"),
            ("Hello", "\n" * 20000 + "x"),
            ("Hello", "total" + " " * 20000 + "x"),
            ("Hello", "Use the code: 123456\nlog" + " " * 10000 + "x"),
            ("Your login code", "Confirmation code: " + "ABCDE-" * 4000),  # email mask rescanned every hyphen
            ("Your login code", "Enter the login code:" + " " * 20000 + "QHFKXWT"),
            ("Your login code", "otp ABCDE " * 1000),
            ("Your login code", "<div><!--" * 3000),  # unclosed HTML used to rescan to the end per tag
            ("Your login code", "<style>" * 4000),
            ("Your login code", '<a href="https://x">' * 2000),
            ("Your login code", "2024\n" * 6000),
            ("Your login code", "G-123456 " * 4000),
        ):
            started = time.perf_counter()
            extract_otp_codes(subject, "", body)
            self.assertLess(time.perf_counter() - started, 0.5, body[:12])

    def test_golden_audit_false_positives_stay_out(self) -> None:
        # Shapes from the real-mailbox golden run (synthetic values).
        receipt = extract_otp_codes(
            "Your receipt from Streamly",
            "",
            "Thanks for subscribing. Amount: $4.99 Transaction ID: TX88 Tax: $0.45 "
            "Authorization Code: 482913 Card Type: Credit Card ending 4242",
        )
        self.assertIsNone(receipt["code"])
        licence = extract_otp_codes(
            "Your security code",
            "",
            "Use this to sign in. Bank Pty Ltd ABN 11 222 333 444 AFSL and Australian Credit Licence 482913.",
        )
        self.assertNotEqual(licence["code"], "482913")
        brand = extract_otp_codes(
            "Security alert",
            "",
            "Dear Customer, your security matters to us at 1Password and we will never ask for it.",
        )
        self.assertIsNone(brand["code"])
        steam = extract_otp_codes(
            "Your Steam account: Access from new computer",
            "",
            "Dear gamer42, Here is the Steam Guard code you need to login to account gamer42: K7QX2 "
            "This email was generated because of a login attempt from a new device.",
        )
        self.assertEqual(steam["code"], "K7QX2")
        meeting = extract_otp_codes(
            "Updated invitation: Weekly sync",
            "",
            "Join Zoom Meeting https://zoom.example/j/1 Meeting ID: 812 3456 7890 Passcode: 482913 "
            "One tap mobile +61212345678,,81234567890#",
        )
        self.assertIsNone(meeting["code"])
        promo = extract_otp_codes("Our summer sale is on", "", "Take 20% off everything in the shop. Enter the code SUMMER24 at checkout.")
        self.assertIsNone(promo["code"])
        booking = extract_otp_codes("Reservation confirmed", "", "Your reservation is confirmed for your stay. Confirmation Code: HM4QXZ")
        self.assertIsNone(booking["code"])
        shop_login = extract_otp_codes(
            "Your verification code",
            "",
            "Use this code to sign in to the shop: 482913. Our sale ends Sunday.",
        )
        self.assertEqual(shop_login["code"], "482913")
        for body in (
            "Enter the code below to finish creating your account:\n\n482913\n\nThis code expires in 10 minutes.",
            "Enter the code below to finish creating your account: 482913 This code expires in 10 minutes.",
        ):
            self.assertEqual(extract_otp_codes("Complete your registration", "", body)["code"], "482913")
        labels = extract_otp_codes(
            "Your sign-in code request", "", "Your sign-in code could not be generated.\n\nCustomer number\n\n156605"
        )
        self.assertIsNone(labels["code"])
        weak_promo = extract_otp_codes("Fresh ideas for the weekend", "", "Use the code HOLIDAY24 to get started.")
        self.assertIsNone(weak_promo["code"])
        humble = extract_otp_codes(
            "Example account protection", "", "please enter the following code into your account: 7QX842K If this was not you"
        )
        self.assertEqual(humble["code"], "7QX842K")
        # A real authorization code outside a payment receipt still counts.
        real = extract_otp_codes("Your authorization code", "", "Your authorization code is 482913. It expires in 10 minutes.")
        self.assertEqual(real["code"], "482913")

    def test_recall_passes_keep_marketing_and_meetings_out(self) -> None:
        none_cases = [
            ("Promo", "Save 20% today", "Verify your email to unlock deals. Use promo code: SAVE20X at checkout"),
            ("Zoom", "Invitation: Interview with Acme",
             "Sign in to Zoom. Meeting ID: 81234567890 Passcode: aB3-x9k2PQ"),
            ("Dial-in", "Webinar Thursday", "Verify your seat. Dial-in Number: 1 800 555 0199 Access Code 824411"),
            ("Two numbers", "Verify your email", "Order 123456 and invoice 654321 need you to verify your email."),
            ("Card", "Security code changed", "Your security code for the card ending in 4821 was changed."),
            ("TestFlight", "T3 Code Personal - t3code 1.2.3 (202612101234) for iOS is now available to test.",
             "T3 Code Personal - t3code 1.2.3 is ready to test on iOS. If you use T3 Code Personal - t3code, "
             "you agree to share data."),
            ("Title word", "Your login code", "Welcome Never share this code with anyone."),
            ("Plain words", "Your verification code", "Your verification code is:\nbelow\nThanks"),
            ("Statement", "Your Visa statement is now available",
             "Log in to verify your details. Account 482913 statement ready."),
            ("Birthday promo", "Messina for your birthday!", "Show this at the counter. Birthday treat code below: B42FREEX"),
            ("Marketing caps", "We're still up to stuff.", "Confirm your email. Use the code: STUFFNOW"),
            ("Conference", "RESET Challenge Conference Call",
             "Confirm attendance. Call-in Number: +1-800-555-0199 Access Code 824411"),
            ("Request id", "Verify your device (request id: 1234abcd)", "Approve this request. Reference 99887766."),
            # Contributor audit: the promo wording is only in the subject.
            ("Subject promo", "Your Cloudflare promo code",
             "Sign in to your dashboard and enter this code: PRO50OFF2\nThe code expires in 30 days."),
        ]
        for name, subject, body in none_cases:
            with self.subTest(name):
                self.assertIsNone(extract_otp_codes(subject, "", body)["code"])

    def test_shop_or_hotel_name_in_the_subject_keeps_the_login_code(self) -> None:
        for subject, body in [
            ("Sign in to Shop", "Your code is 482913. It expires in 10 minutes."),
            ("Log in to Example Rewards", "Your code is 482913. It expires in 10 minutes."),
            ("Your guest access", "Enter this code to sign in: 482913"),
            ("Your Hotel Example login", "Your code: 482913"),
        ]:
            with self.subTest(subject):
                self.assertEqual(extract_otp_codes(subject, "", body)["code"], "482913")

    def test_rejects_false_positives_strictly(self) -> None:
        # Years, dates, times, currency, CSS hex, phone, address/zip, order/invoice, promo, SHA256
        noisy_non_auth = (
            "Order #482910 confirmed on 2026-12-07 at 14:30 UTC.\n"
            "Invoice 884422 total: $1234.00 (USD 4500).\n"
            "Use promo code SAVE2026 or discount code 998877.\n"
            "Ship to 1234 Main Street, Suite 5678, San Francisco CA 94107 (PO Box 4321).\n"
            "Questions? Call 555-1234, 1-800-555-0199, +61 491 570 006, or (02) 5550 4567.\n"
            "Theme color: #123456 background: #A1B2C3. Hash: SHA256.\n"
            "Copyright 2026 Acme Inc."
        )
        res = extract_otp_codes("Your order confirmation", "", noisy_non_auth)
        self.assertIsNone(res["code"])
        self.assertEqual(res["candidates"], [])

        # Unanchored year in an auth email must NOT be extracted as a 4-digit PIN
        year_only = extract_otp_codes(
            "Verify your email address",
            "",
            "Please click the link to verify your email.\n\n2026\n\nCopyright 2026 Example Inc.",
        )
        self.assertIsNone(year_only["code"])

        # Numbers inside a verification URL must NOT be extracted as OTP codes
        url_only = extract_otp_codes(
            "Finish signing in",
            "",
            "Use this verification link: https://app.example.com/verify/482910?token=A1B2C3D4",
        )
        self.assertIsNone(url_only["code"])

        # Pure alphabetic uppercase words & lowercase words rejected
        words_only = extract_otp_codes(
            "Verification code",
            "",
            "Your verification code is EXPIRED. Please request a new code.",
        )
        self.assertIsNone(words_only["code"])

    def test_magic_links_opt_in_scheme_filter_and_anomaly_suppression(self) -> None:
        body = (
            "Finish signing in using your magic link:\n"
            "https://app.boat.dev/auth/magic?token=xyz987\n"
            "Insecure link: http://evil.example/login?token=123\n"
            "Script link: javascript:alert(1)\n"
            "Data link: data:text/html,<h1>hi</h1>\n"
            "Logo: https://cdn.boat.dev/verify/logo.png\n"
            "Unsubscribe: https://app.boat.dev/unsubscribe?token=abc\n"
        )
        no_link = extract_otp_codes("Finish signing in", "", body, include_link=False)
        self.assertEqual(no_link["magic_links"], [])

        with_link = extract_otp_codes("Finish signing in", "", body, include_link=True)
        self.assertEqual(with_link["magic_links"], ["https://app.boat.dev/auth/magic?token=xyz987"])

        # untrusted_anomaly=True MUST suppress all links
        anomalous = extract_otp_codes(
            "Finish signing in",
            "",
            body,
            include_link=True,
            untrusted_anomaly=True,
        )
        self.assertEqual(anomalous["magic_links"], [])

    def test_obfuscated_zero_width_and_fullwidth_code(self) -> None:
        res = extract_otp_codes(
            "Your ｖｅｒｉｆｉｃａｔｉｏｎ ｃｏｄｅ",
            "",
            "Your verifi\u200bcation code is ４８２\u200b９１０.",
        )
        self.assertEqual(res["code"], "482910")

if __name__ == "__main__":
    unittest.main()
