"""Release archive contract. No signing material is needed for these tests."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
COMMAND = [sys.executable, str(ROOT / "scripts/package.py")]


class PackageTest(unittest.TestCase):
    def test_reproducible_installable_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for attempt in range(2):
                subprocess.run([*COMMAND, "--output", directory], check=True)
                [archive] = output.glob("*-unsigned.tar.gz")
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                self.assertEqual(digest, (output / (archive.name + ".sha256")).read_text().split()[0])
                if attempt == 0:
                    first = digest
            self.assertEqual(first, digest)
            with tarfile.open(archive) as package:
                names = []
                for item in package:
                    self.assertTrue(item.name == "ransomware_protection" or item.name.startswith("ransomware_protection/"))
                    self.assertTrue(item.isfile() or item.isdir())
                    if item.isfile():
                        names.append(item.name.split("/", 1)[1])
                self.assertTrue({"lib/DavPlugin.php", "lib/ContentSample.php", "lib/IncidentAssessment.php", "lib/PendingUpload.php",
                                 "lib/S3Publication.php", "lib/S3Multipart.php", "lib/S3Samples.php", "lib/ChunkUpload.php", "lib/BulkUpload.php", "lib/StructuredText.php", "lib/NumericTable.php", "lib/TableFilter.php", "lib/UploadReview.php",
                                 "resources/notes.txt", "templates/admin.php",
                                 "css/settings.css", "js/settings.js", "img/app.svg", "img/settings.svg", "CHANGELOG.md",
                                 "NOTICE.md", "COPYING"}.issubset(names))
                self.assertNotIn("appinfo/signature.json", names)
                for name in names:
                    self.assertNotIn("..", Path(name).parts)
                    self.assertNotIn(Path(name).parts[0], {".git", ".github", "tests", "scripts", "build"})
                    self.assertNotIn(Path(name).suffix, {".key", ".csr", ".pem", ".crt", ".phar"})
                info = ET.fromstring(package.extractfile("ransomware_protection/appinfo/info.xml").read())
                self.assertEqual(info.findtext("id"), "ransomware_protection")
                self.assertEqual(archive.name, f"ransomware_protection-{info.findtext('version')}-unsigned.tar.gz")

    def test_incomplete_signing_request_never_falls_back_to_unsigned(self):
        with tempfile.TemporaryDirectory() as output:
            result = subprocess.run([*COMMAND, "--output", output, "--occ", "missing"], capture_output=True)
            self.assertNotEqual(0, result.returncode)
            self.assertIn(b"--certificate", result.stderr)
            self.assertEqual([], list(Path(output).iterdir()))


if __name__ == "__main__":
    unittest.main()
