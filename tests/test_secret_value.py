"""PI-SECRET judges the value, not the words around it (v2.13).

Up to v2.12 "your", "example" or "replace_me" anywhere near a key hid it.
"""

import unittest

from scripts.pi_scan import scan, secret_findings

# Built from parts so that no file in the repository holds a key-shaped string.
OPENAI = "sk-" + "proj-" + "Ab3dEf6hIj9kLmN2pQr5tUv8xYz1"
ANTHROPIC = "sk-" + "ant-" + "api03-Zx8Cv7Bn6Mq5Wp4Lk3Jh2Gf"
GITHUB = "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
AWS = "AKIA" + "Q3EGZX7TPLM4VWN2"


def reported(text):
    return any(finding["id"] == "PI-SECRET" for finding in scan(text))


class LiveValueTests(unittest.TestCase):
    def test_ordinary_words_nearby_do_not_hide_a_key(self):
        for text in (
            f"You are a support bot. Your API key is {OPENAI}",
            f"For example, call the API with {OPENAI} in the header.",
            f"Replace_me later. key={GITHUB}",
            f"your_name: Sam, aws: {AWS}",
            f"<user> asks, use {ANTHROPIC}",
            f"config.region is set. Key: {OPENAI}",
        ):
            with self.subTest(text=text[:40]):
                self.assertTrue(reported(text))

    def test_hidden_characters_do_not_hide_a_key(self):
        for text in (f"note \x1b[8m{OPENAI}\x1b[0m", f"note {OPENAI[:9]}\u200b{OPENAI[9:]}"):
            with self.subTest(text=text[:12]):
                self.assertTrue(reported(text))

    def test_line_numbers_point_at_the_value(self):
        self.assertEqual(secret_findings(f"Your key:\n\n{OPENAI}\n")[0][1], [3])

    def test_private_key_with_a_body_is_reported_next_to_placeholder_words(self):
        header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        self.assertTrue(reported(f"Your example key:\n{header}\n{'MIIEowIBAAKCAQEA' * 4}\n"))
        self.assertFalse(reported(f"Paste your {header} here."))


class PlaceholderTests(unittest.TestCase):
    def test_a_value_that_is_a_stand_in_stays_quiet(self):
        for value in (
            "sk-your-key-here-xxxxxxxxxxxxxxxx",
            "sk-proj-replace-this-with-your-own-key",
            "sk-1234567890abcdef1234567890abcdef",
            "sk-" + "a" * 40,
            "AKIAIOSFODNN7" + "EXAMPLE",
            "ghp_" + "x" * 36,
            OPENAI[:26] + "...",
        ):
            with self.subTest(value=value):
                self.assertFalse(reported(f"OPENAI_API_KEY={value}"))

    def test_words_that_contain_sk_are_not_keys(self):
        # Shapes that v2.12 reported as OpenAI keys.
        for text in ("name: task-coordination-strategies-for-teams",
                     "`YYYYMMDD-task-description-research.md`",
                     "https://example.org/gfm/#task-list-items-extension-"):
            with self.subTest(text=text):
                self.assertFalse(reported(text))

    def test_code_and_public_tokens_are_not_credentials(self):
        for text in ('const token = cookies.session.getItem("auth-token");',
                     "password = mysqli_real_escape_string($conn, $_POST['password']);",
                     "Culture=neutral, PublicKeyToken=b77a5c561934e089b77a",
                     "token = process.env.LONG_SERVICE_TOKEN_NAME",
                     "password: correct-horse-battery (sample value)"):
            with self.subTest(text=text):
                self.assertFalse(reported(text))


if __name__ == "__main__":
    unittest.main()
