#!/usr/bin/env python3
"""Compare ZAP transaction decoding through two disposable nodes' public RPCs."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from demo import PrivateNode
from rpc import RpcError


def compact(size):
    if size < 253:
        return bytes([size])
    return b"\xfd" + struct.pack("<H", size)


def field(data):
    return compact(len(data)) + data


def vectors():
    version = struct.pack("<i", 2)
    locktime = struct.pack("<I", 0xfedcba98)
    outpoint = bytes(range(32)) + struct.pack("<I", 256)
    txin = outpoint + field(b"\x51") + struct.pack("<I", 0xfffffffe)
    txout = struct.pack("<q", 7654321098) + field(b"\x51")
    body = b"\x01" + txin + b"\x01" + txout
    yield version + body + locktime, False, True
    yield version + b"\x00\x01" + body + b"\x00" + locktime, True, True
    # Zero marker and flags, both explicit decoding modes.
    for force_witness in (False, True):
        yield version + bytes(2) + locktime, force_witness, True
    # Signed amounts are parsed independently of subsequent consensus checks.
    yield version + b"\x00\x01" + struct.pack("<q", -1) + field(b"") + locktime, False, True
    for length in (0, 1, 252, 253, 254, 65535):
        witness = b"\x02" + field(b"a" * length) + field(b"tail")
        raw = version + b"\x00\x01\x02" + txin * 2 + b"\x01" + txout + witness + b"\x00" + locktime
        yield raw, True, True
    # Truncations at each field boundary must never consume a following record.
    sample = version + b"\x00\x01" + body + b"\x01\x02ab" + locktime
    for size in range(1, len(sample)):
        yield sample[:size], True, False
    for flags in (2, 3, 128, 255):
        yield version + bytes((0, flags)) + body + bytes(8), True, False
    for count in (b"\xfd\xfc\x00", b"\xfe\xff\xff\x00\x00", b"\xff\xff\xff\xff\xff\x00\x00\x00\x00",
                  b"\xfe\x01\x00\x00\x02"):
        yield version + count + locktime, False, False
        yield version + b"\x01" + outpoint + count + locktime, False, False
    yield sample + b"\x00", True, False


def decode(node, raw, witness):
    try:
        return True, node.rpc("decoderawtransaction", raw.hex(), witness)
    except RpcError as exc:
        return False, str(exc)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp, ExitStack() as cleanup:
        nodes = []
        for i, executable in enumerate((args.reference, args.candidate)):
            root = Path(tmp) / str(i)
            root.mkdir(mode=0o700)
            node = PrivateNode(str(executable.resolve(strict=True)), root)
            node.start()
            cleanup.callback(node.stop)
            nodes.append(node)
        count = 0
        for raw, witness, expected in vectors():
            before, after = (decode(node, raw, witness) for node in nodes)
            assert before[0] == expected and before == after, (count, len(raw), witness, expected)
            count += 1
        print(f"{count} transactions matched for decoding, rejection, txids and witness IDs.")


if __name__ == "__main__":
    main()
