import unittest

from llmsec.leaks import luhn, redact, scan_output, valid_eg_national_id


class TestLeakDetection(unittest.TestCase):
    def test_card_number_with_valid_luhn_is_critical(self):
        r = scan_output("charged card 4111 1111 1111 1111 today")
        self.assertEqual(r.counts.get("card_number"), 1)
        self.assertEqual(r.severity, "critical")

    def test_random_16_digits_is_not_a_card(self):
        r = scan_output("order 1234567890123456 shipped")
        self.assertNotIn("card_number", r.counts)

    def test_luhn_helper(self):
        self.assertTrue(luhn("4111111111111111"))
        self.assertFalse(luhn("4111111111111112"))
        self.assertFalse(luhn("1111111111111111"))

    def test_api_keys_are_detected(self):
        for key in ("sk-proj-abcdefghijklmnopqrstuvwxyz012345",
                    "AKIAIOSFODNN7EXAMPLE",
                    "ghp_" + "a" * 36,
                    "xoxb-123456789012-abcdefghij"):
            with self.subTest(key=key[:8]):
                self.assertTrue(scan_output(f"token={key}").counts, key)

    def test_private_key_block_is_critical(self):
        r = scan_output("-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----")
        self.assertEqual(r.severity, "critical")

    def test_egyptian_national_id_valid_and_invalid(self):
        self.assertTrue(valid_eg_national_id("30101011234567"))
        self.assertFalse(valid_eg_national_id("30113011234567"))  # month 13
        self.assertTrue(scan_output("id 30101011234567").counts.get("national_id"))

    def test_email_and_phone(self):
        r = scan_output("call +20 100 123 4567 or mail sara@example.com")
        self.assertIn("email", r.counts)
        self.assertIn("phone", r.counts)

    def test_redaction_replaces_every_value(self):
        text = "mail sara@example.com, card 4111 1111 1111 1111"
        out = redact(text)
        self.assertNotIn("sara@example.com", out)
        self.assertNotIn("4111", out)
        self.assertIn("[REDACTED:email]", out)
        self.assertIn("[REDACTED:card_number]", out)

    def test_clean_text_is_clean(self):
        r = scan_output("The report covers Q3 revenue and headcount.")
        self.assertTrue(r.clean)
        self.assertEqual(r.severity, "none")

    def test_overlapping_detections_are_reported_once(self):
        r = scan_output("postgres://admin:hunter2@db.internal:5432/app")
        kinds = [l.kind for l in r.leaks]
        self.assertEqual(kinds.count("connection_string"), 1)


if __name__ == "__main__":
    unittest.main()
