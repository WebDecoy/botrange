import hashlib
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
import zipfile


ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "scripts/verify-workbench-package.py"
PREFIX = "botrange-workbench_linux_amd64"


class WorkbenchPackageVerificationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def package(self, name="valid.zip", change_binary=False, unsafe=False):
        target = self.root / name
        payload = {
            "botrange": b"binary",
            "README.md": b"guide",
            "LICENSE": b"license",
            "NOTICE": b"notice",
            "PROVENANCE.json": json.dumps({"schema":"botrange-local-package.v1","head_revision":"0" * 40,"source_state":"local-working-tree-build","working_tree_clean":False,"viewer_assets":True,"authentication":"unsigned","published":False}).encode(),
        }
        manifest = "".join(f"{hashlib.sha256(data).hexdigest()}  {entry}\n" for entry, data in sorted(payload.items()))
        payload["SHA256SUMS"] = manifest.encode("ascii")
        if change_binary:
            payload["botrange"] += b"changed"
        with zipfile.ZipFile(target, "x") as archive:
            for entry, data in sorted(payload.items()):
                path = f"{PREFIX}/{entry}"
                info = zipfile.ZipInfo(path, (1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = ((stat.S_IFREG | (0o755 if entry == "botrange" else 0o644)) << 16)
                archive.writestr(info, data)
            if unsafe:
                archive.writestr("../extra", b"unsafe")
        return target

    def verify(self, path):
        return subprocess.run([sys.executable, VERIFY, path], cwd=ROOT, capture_output=True, text=True)

    def test_accepts_complete_package(self):
        result = self.verify(self.package())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("integrity=verified", result.stdout)
        self.assertIn("authentication=unsigned", result.stdout)

    def test_rejects_changed_binary(self):
        result = self.verify(self.package("changed.zip", change_binary=True))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("changed file: botrange", result.stderr)

    def test_rejects_unsafe_path(self):
        result = self.verify(self.package("unsafe.zip", unsafe=True))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsafe path", result.stderr)


if __name__ == "__main__":
    unittest.main()
