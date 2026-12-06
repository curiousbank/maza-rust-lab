#!/usr/bin/env python3
"""Check the compiled ZAP Merkle ABI against an independent level-by-level tree."""
import ctypes as c
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
Digest = c.c_ubyte * 32
Pointer = c.POINTER(Digest)
Pair = c.CFUNCTYPE(None, Pointer, Pointer, Pointer)
PathBuffer = Digest * (8 * c.sizeof(c.c_size_t))


def hash_pair(left, right):
    return sha256(sha256(left + right).digest()).digest()


@Pair
def native_pair(left, right, output):
    output[0][:] = hash_pair(bytes(left[0]), bytes(right[0]))


def levels(leaves):
    rows = [list(leaves)]
    while len(rows[-1]) > 1:
        row = rows[-1]
        rows.append([hash_pair(row[i], row[min(i + 1, len(row) - 1)])
                     for i in range(0, len(row), 2)])
    return rows


class RustMerkle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workspace = tempfile.TemporaryDirectory()
        cls.addClassCleanup(workspace.cleanup)
        library = Path(workspace.name) / "merkle.so"
        subprocess.run(["rustc", "--edition=2021", "--crate-type=cdylib", "-C", "panic=abort",
                        "-O", str(ROOT / "src/consensus/zap.rs"), "-o", str(library)], check=True)
        cls.lib = c.CDLL(str(library))
        cls.lib.zap_merkle_root.argtypes = [Pointer, c.c_size_t, Pair, Pointer]
        cls.lib.zap_merkle_root.restype = c.c_bool
        cls.lib.zap_merkle_branch.argtypes = [Pointer, c.c_size_t, c.c_uint32, Pair, Pointer]
        cls.lib.zap_merkle_branch.restype = c.c_size_t
        cls.lib.zap_merkle_from_branch.argtypes = [Pointer, Pointer, c.c_size_t, c.c_uint32, Pair, Pointer]
        cls.lib.zap_merkle_from_branch.restype = None

    def check_tree(self, leaves, positions, mutated=False):
        rows = levels(leaves)
        data = (Digest * len(leaves))(*(Digest.from_buffer_copy(h) for h in leaves)) if leaves else None
        root = Digest(*([0xff] * 32))
        self.assertEqual(self.lib.zap_merkle_root(data, len(leaves), native_pair, c.byref(root)), mutated)
        self.assertEqual(bytes(root), rows[-1][0] if leaves else bytes(32))
        for pos in positions:
            with self.subTest(size=len(leaves), position=pos):
                path = PathBuffer()
                length = self.lib.zap_merkle_branch(data, len(leaves), pos, native_pair, path)
                expected = []
                if pos < len(leaves):
                    for depth, row in enumerate(rows[:-1]):
                        other = (pos >> depth) ^ 1
                        expected.append(row[min(other, len(row) - 1)])
                self.assertEqual([bytes(h) for h in path[:length]], expected)
                if pos < len(leaves):
                    result = Digest()
                    self.lib.zap_merkle_from_branch(c.byref(data[pos]), path if length else None,
                                                    length, pos, native_pair, c.byref(result))
                    self.assertEqual(bytes(result), bytes(root))

    def test_tree_shapes_and_proofs(self):
        leaves = [sha256(i.to_bytes(4, "little")).digest() for i in range(1025)]
        for size in [*range(34), 63, 64, 65, 255, 256, 257, 1023, 1024, 1025]:
            positions = list(range(size)) if size < 66 else [0, 1, size // 2, size - 2, size - 1]
            self.check_tree(leaves[:size], [*positions, size, 0xffffffff])

    def test_duplicate_accounting_excludes_padding(self):
        a, b, c_ = (sha256(bytes([i])).digest() for i in range(3))
        self.check_tree([a, b, c_], range(3))
        self.check_tree([a, a, b], range(3), mutated=True)
        self.check_tree([a, b, a, b], range(4), mutated=True)

    def test_branch_orientation_after_the_last_index_bit(self):
        leaf = sha256(b"leaf").digest()
        siblings = [sha256(bytes([i])).digest() for i in range(40)]
        data = (Digest * len(siblings))(*(Digest.from_buffer_copy(h) for h in siblings))
        for position in (0, 1, 0x80000000, 0xffffffff):
            expected = leaf
            for i, sibling in enumerate(siblings):
                expected = hash_pair(sibling, expected) if position & (1 << i) else hash_pair(expected, sibling)
            actual = Digest()
            self.lib.zap_merkle_from_branch(c.byref(Digest.from_buffer_copy(leaf)), data,
                                            len(siblings), position, native_pair, c.byref(actual))
            self.assertEqual(bytes(actual), expected)


if __name__ == "__main__":
    unittest.main()
