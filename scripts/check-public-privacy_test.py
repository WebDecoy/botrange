import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("public_privacy", ROOT / "scripts" / "check-public-privacy.py")
PRIVACY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PRIVACY)


class PublicPrivacyRules(unittest.TestCase):
    def test_secret_classes_are_detected_without_values_in_output(self):
        samples = {
            "github-token": b"ghp_" + b"a" * 24,
            "gitlab-token": b"glpat-" + b"b" * 24,
            "slack-token": b"xoxb-" + b"c" * 24,
            "npm-token": b"npm_" + b"d" * 24,
            "stripe-live-key": b"sk_" + b"live_" + b"e" * 20,
            "google-api-key": b"AI" + b"za" + b"f" * 24,
            "aws-access-key": b"AK" + b"IA" + b"0" * 16,
            "private-key-material": b"-----BEGIN PRIVATE" + b" KEY-----",
            "absolute-user-path": b"/Us" + b"ers/example/private",
        }
        for rule, sample in samples.items():
            with self.subTest(rule=rule):
                self.assertIsNotNone(PRIVACY.RULES[rule].search(sample))

    def test_public_allowlist_excludes_private_product_material(self):
        self.assertTrue(PRIVACY.public("docs/release-readiness.md"))
        self.assertTrue(PRIVACY.public("docs-site/scripts/sync-docs.mjs"))
        self.assertFalse(PRIVACY.public("docs/product/PRD.md"))
        self.assertFalse(PRIVACY.public("docs/audits/private.md"))
        self.assertFalse(PRIVACY.public("docs/implementation-status.md"))


if __name__ == "__main__":
    unittest.main()
