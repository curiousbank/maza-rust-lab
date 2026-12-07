"""Prepare an exact MAZA parent archive for a fresh ZAP node's native -loadblock."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
from tempfile import NamedTemporaryFile

from parent_archive import GENESIS, MAGIC, MAX_BLOCK, header_id
from protocol import ZAP_CHAIN_ID, ZAP_PARENT_HEIGHT, ZAP_PARENT_HASH


# Each entry binds the complete input file, its final header and the new P2P magic.
PROFILES = {
    "zap": (ZAP_PARENT_HEIGHT, ZAP_PARENT_HASH, ZAP_CHAIN_ID[:4],
            "61d940e4c4444140618e76574a91dff332dba398391fc9b0458972708013cf24"),
    "rehearsal": (100100, "0000000000001d1621c7d648171c644e9619d5a6ad9554b28faf3a6ef4041904",
                  bytes.fromhex("c4d610f5"), "7b281c8136d59e2fc3f460906084edc870ec5c72f3fc6231a692840454f3f45c"),
}


def prepare(source, dest, profile):
    height, tip, magic, expected_sha = PROFILES[profile]
    if dest.exists() or source.is_symlink() or not source.is_file():
        raise ValueError("Choose a regular parent archive and a new output path")
    original = hashlib.sha256()
    framed = hashlib.sha256()
    previous = bytes(32)
    with source.open("rb") as stream, NamedTemporaryFile(dir=dest.parent) as out:
        for index in range(height + 1):
            frame = stream.read(8)
            if len(frame) != 8 or frame[:4] != MAGIC:
                raise ValueError(f"Invalid MAZA framing at block {index}")
            size = struct.unpack_from("<I", frame, 4)[0]
            if not 81 <= size <= MAX_BLOCK:
                raise ValueError(f"Invalid size at block {index}")
            block = stream.read(size)
            if len(block) != size or block[4:36] != previous:
                raise ValueError(f"Unexpected ancestry at block {index}")
            if struct.unpack_from("<I", block)[0] == 0x205a0000:
                raise ValueError(f"Child header version occurs in parent history at block {index}")
            previous = header_id(block[:80])
            if index == 0 and previous != GENESIS:
                raise ValueError("Wrong MAZA genesis")
            child_frame = magic + frame[4:]
            original.update(frame)
            original.update(block)
            framed.update(child_frame)
            framed.update(block)
            out.write(child_frame)
            out.write(block)
        if stream.read(1) or previous[::-1].hex() != tip or original.hexdigest() != expected_sha:
            raise ValueError("Opening archive differs from the selected checkpoint")
        out.flush()
        os.fsync(out.fileno())
        os.link(out.name, dest)
        parent = os.open(dest.parent, os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    return dict(profile=profile, last_shared_height=height, last_shared_hash=tip,
                blocks=height + 1, input_sha256=expected_sha, output_sha256=framed.hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.archive, args.output, args.profile)))
