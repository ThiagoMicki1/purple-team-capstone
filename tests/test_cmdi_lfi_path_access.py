"""Exercise path containment using only a temporary synthetic file."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "checks"))

from scoped_file_access import read_scoped


class ScopedFileAccessTest(unittest.TestCase):
    def test_approved_synthetic_file_is_readable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "approved-root"
            root.mkdir()
            approved = root / "manual.txt"
            approved.write_text("synthetic sample", encoding="utf-8")

            value = read_scoped(root, "manual.txt", lambda path: path.read_text(encoding="utf-8"))

            self.assertEqual(value, "synthetic sample")

    def test_traversal_and_absolute_paths_are_rejected_before_reader(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "approved-root"
            root.mkdir()
            outside = base / "outside.txt"
            outside.write_text("synthetic outside", encoding="utf-8")
            reader = Mock()

            for request_path in (
                "../outside.txt", r"..\outside.txt", "%2e%2e/outside.txt",
                "%252e%252e%255coutside.txt", str(outside),
            ):
                with self.subTest(request_path=request_path):
                    with self.assertRaises(PermissionError):
                        read_scoped(root, request_path, reader)
                    reader.assert_not_called()


if __name__ == "__main__":
    unittest.main()
