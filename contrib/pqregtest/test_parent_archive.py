import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from parent_archive import GENESIS, MAGIC, extract, header_id


# A real genesis header and synthetic bodies. Only the native validator checks blocks.
GENESIS_HEADER = bytes.fromhex(
    "01000000" + "00" * 32 +
    "4f9f58d1d1c7dd6c2818dabb394af876bb8d16fc4c59d99d9834588e3796d4621"
    "b20e552f0ff0f1e2915a87c")


def frame(header):
    body = header + b"\x00"
    return MAGIC + struct.pack("<I", len(body)) + body


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.first = self.root / "blk00000.dat"
        self.second = self.root / "blk00001.dat"
        self.output = self.root / "export.dat"
        self.parent = frame(GENESIS_HEADER)
        self.child_header = bytes(4) + GENESIS + bytes(44)
        self.child = frame(self.child_header)
        self.tip = header_id(self.child_header)[::-1].hex()

    def test_late_parent_competing_sibling_and_padding(self):
        sibling = frame(self.child_header[:-1] + b"\x01")
        self.first.write_bytes(sibling + self.child + bytes(32))
        self.second.write_bytes(self.parent)
        expected = self.parent + self.child
        digest = extract(self.root, 1, self.tip, self.output)
        self.assertEqual(self.output.read_bytes(), expected)
        self.assertEqual(digest, hashlib.sha256(expected).hexdigest())

    def test_existing_output_is_preserved(self):
        self.output.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            extract(self.root, 1, self.tip, self.output)
        self.assertEqual(self.output.read_bytes(), b"keep")

    def test_zero_padding_between_frames_is_not_exported(self):
        self.first.write_bytes(self.parent + bytes(8) + self.child)
        extract(self.root, 1, self.tip, self.output)
        self.assertEqual(self.output.read_bytes(), self.parent + self.child)

    def test_incomplete_or_misidentified_history_leaves_no_export(self):
        for data, height in [(self.child, 1), (self.parent + self.child, 2),
                             (self.parent + self.child[:-1], 1),
                             (self.parent + bytes(8) + b"x" + self.child, 1)]:
            with self.subTest(size=len(data), height=height):
                self.first.write_bytes(data)
                with self.assertRaises(ValueError):
                    extract(self.root, height, self.tip, self.output)
                self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
