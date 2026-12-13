import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
import hashlib
import zipfile


ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / "scripts/stage-public-source.py"
VERIFY = ROOT / "scripts/verify-public-source.py"


class PublicSourceVerificationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.archive = Path(cls.temp.name) / "source.zip"
        subprocess.run([sys.executable, STAGE, cls.archive], cwd=ROOT, check=True, capture_output=True, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def verify(self, path):
        return subprocess.run([sys.executable, VERIFY, path], cwd=ROOT, capture_output=True, text=True)

    def test_accepts_complete_unchanged_export(self):
        result = self.verify(self.archive)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("verification=integrity-only", result.stdout)

    def test_rejects_changed_payload(self):
        changed = Path(self.temp.name) / "changed.zip"
        with zipfile.ZipFile(self.archive) as source, zipfile.ZipFile(changed, "x") as output:
            for info in source.infolist():
                data = source.read(info)
                if info.filename == "README.md":
                    data += b"changed\n"
                output.writestr(info, data)
        result = self.verify(changed)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("changed file: README.md", result.stderr)

    def test_rejects_unsafe_path_before_extraction(self):
        unsafe = Path(self.temp.name) / "unsafe.zip"
        with zipfile.ZipFile(unsafe, "x") as output:
            output.writestr("../README.md", "unsafe")
        result = self.verify(unsafe)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsafe or duplicate path", result.stderr)

    def test_rejects_new_secret_even_with_updated_manifest(self):
        secret = Path(self.temp.name) / "secret.zip"
        with zipfile.ZipFile(self.archive) as source:
            entries = {info.filename: (info, source.read(info)) for info in source.infolist()}
        readme_info, readme = entries["README.md"]
        entries["README.md"] = (readme_info, readme + ("gh" + "p_" + "A" * 24).encode() + b"\n")
        manifest = "".join(
            f"{hashlib.sha256(data).hexdigest()}  {name}\n"
            for name, (_, data) in sorted(entries.items())
            if name != "MANIFEST.sha256"
        ).encode("ascii")
        manifest_info, _ = entries["MANIFEST.sha256"]
        entries["MANIFEST.sha256"] = (manifest_info, manifest)
        with zipfile.ZipFile(secret, "x") as output:
            for _, (info, data) in sorted(entries.items()):
                output.writestr(info, data)
        result = self.verify(secret)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("privacy rule github-token matched README.md", result.stderr)


if __name__ == "__main__":
    unittest.main()
