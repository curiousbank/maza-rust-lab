#!/usr/bin/env python3
"""Compare the compiled ZAP Rust ABI with independent, arbitrary-precision arithmetic."""
import ctypes as c
import random
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
Hash = c.c_uint8 * 32
Window = c.c_uint32 * 24
MASK = (1 << 256) - 1
LIMIT = (1 << 250) - 1
COIN = 100_000_000


def encoded(value):
    if not value:
        return 0
    size = (value.bit_length() + 7) // 8
    mantissa = value << (8 * (3 - size)) if size <= 3 else value >> (8 * (size - 3))
    if mantissa >= 0x800000:
        mantissa >>= 8
        size += 1
    return (size << 24) | mantissa


def decoded(bits):
    size, word = bits >> 24, bits & 0x7fffff
    return word << (8 * (size - 3)) if size >= 3 else word >> (8 * (3 - size))


def little(n):
    return Hash.from_buffer_copy(n.to_bytes(32, "little"))


class RustRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workspace = tempfile.TemporaryDirectory()
        cls.addClassCleanup(workspace.cleanup)
        library = Path(workspace.name) / "rules.so"
        subprocess.run(["rustc", "--edition=2021", "--crate-type=cdylib", "-C", "panic=abort",
                        "-O", str(ROOT/"src/consensus/zap.rs"), "-o", str(library)], check=True)
        cls.lib = c.CDLL(str(library))
        cls.lib.zap_valid_work.argtypes = [Hash, c.c_uint32, Hash]
        cls.lib.zap_valid_work.restype = c.c_bool
        cls.lib.zap_retarget.argtypes = [Window, c.c_int64, c.c_uint32, Hash]
        cls.lib.zap_retarget.restype = c.c_uint32
        cls.lib.zap_subsidy.argtypes = [c.c_int32, c.c_int32, c.c_int64]
        cls.lib.zap_subsidy.restype = c.c_int64

    def test_compact_boundaries_and_hash_order(self):
        rng = random.Random(0x5a4150)
        cases = [0, 0x2003ffff, 0x20040000]
        for exponent in range(256):
            for mantissa in (0, 1, 0x80, 0xff, 0x100, 0xffff, 0x10000, 0x7fffff,
                             0x800000, 0x800001, 0xffffff, rng.randrange(1 << 24)):
                cases.append((exponent << 24) | mantissa)
        for bits in cases:
            target = decoded(bits)
            valid = 0 < target <= LIMIT and not bits & 0x800000
            for digest in (0, target & MASK, (target + 1) & MASK, rng.getrandbits(256)):
                self.assertEqual(self.lib.zap_valid_work(little(digest), bits, little(LIMIT)),
                                 bool(valid and digest <= target), (hex(bits), hex(digest)))

    def test_dgw_against_big_integers(self):
        rng = random.Random(0x444757)
        for i in range(1200):
            targets = [encoded(rng.randrange(1, LIMIT + 1)) for _ in range(24)]
            if i % 3 == 0:
                targets = [encoded(LIMIT)] * 24
            elapsed = rng.choice((-10000, 0, 959, 960, 961, 2879, 2880, 2881, 8639,
                                  8640, 8641, 2**32, rng.randrange(-10000, 20000)))
            avg = decoded(targets[0])
            for count, bits in enumerate(targets[1:], 2):
                avg = ((avg * count + decoded(bits)) & MASK) // (count + 1)
            target = min(LIMIT, avg * min(8640, max(960, elapsed)) // 2880)
            self.assertEqual(self.lib.zap_retarget(Window(*targets), elapsed, 120, little(LIMIT)),
                             encoded(target), (i, elapsed))

    def test_hash_graph_paths_and_failure(self):
        Digest = c.c_uint8 * 64
        Round = c.CFUNCTYPE(c.c_bool, c.c_void_p, c.c_uint32, c.POINTER(c.c_uint8))
        self.lib.zap_minotaurx.argtypes = [Digest, Hash, c.c_void_p, Round]
        self.lib.zap_minotaurx.restype = c.c_bool
        for choices in range(64):
            initial = Digest(*range(64))
            result = Hash()
            calls = []

            @Round
            def step(_, algorithm, digest):
                calls.append(algorithm)
                digest[63] = (choices >> (len(calls) - 1)) & 1
                digest[0] = len(calls)
                return True

            self.assertTrue(self.lib.zap_minotaurx(initial, result, None, step))
            self.assertEqual(len(calls), 7)
            self.assertEqual(calls[-1], 16)
            self.assertEqual(list(result), [7, *range(1, 32)])
        for fail_at in range(7):
            calls = []

            @Round
            def fail(_, algorithm, digest):
                calls.append(algorithm)
                return len(calls) != fail_at + 1

            result = Hash(*([0x77] * 32))
            self.assertFalse(self.lib.zap_minotaurx(Digest(), result, None, fail))
            self.assertEqual(len(calls), fail_at + 1)
            self.assertEqual(bytes(result), b"\x77" * 32)

    def test_subsidy_at_every_transition(self):
        heights = {0, 1, 2**31 - 1}
        for halving in range(65):
            heights.update(100_000 + 950_000 * halving + offset for offset in (-1, 0, 1))
        for height in heights:
            halvings = max(0, height - 100_000) // 950_000
            initial = 5000 if height < 100_000 else 1000
            expected = max(COIN, initial * COIN >> halvings)
            self.assertEqual(self.lib.zap_subsidy(height, 950_000, COIN), expected)


if __name__ == "__main__":
    unittest.main()
