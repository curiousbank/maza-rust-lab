#!/usr/bin/env python3
"""Extract one MAZA256 ancestor chain from public blk files for offline validation."""
import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import struct
import tempfile


GENESIS = bytes.fromhex("00000c7c73d8ce604178dae13f0fc6ec0be3275614366d44b1b4b5c6e238c60c")[::-1]
MAGIC = bytes.fromhex("f8b503df")
MAX_BLOCK = 4_000_000
BLOCK_FILES = "blk[0-9][0-9][0-9][0-9][0-9].dat"


def header_id(header):
    return hashlib.sha256(hashlib.sha256(header).digest()).digest()


def block_headers(path):
    """Yield each framed header and body location from an immutable public blk file."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected regular public block files")
    with path.open("rb") as source:
        limit = os.fstat(source.fileno()).st_size
        while source.tell() < limit:
            frame = source.read(8)
            if frame.startswith(b"\x00"):
                # Core blk files can also contain zero padding between complete frames.
                source.seek(-len(frame), os.SEEK_CUR)
                while source.tell() < limit:
                    chunk = source.read(min(262144, limit - source.tell()))
                    if not chunk:
                        raise ValueError("file truncated in zero padding")
                    rest = chunk.lstrip(b"\x00")
                    if rest:
                        source.seek(-len(rest), os.SEEK_CUR)
                        break
                continue
            if len(frame) != 8 or frame[:4] != MAGIC:
                raise ValueError("unexpected MAZA256 block framing")
            size, = struct.unpack("<I", frame[4:])
            offset = source.tell()
            if size < 81 or size > MAX_BLOCK or offset + size > limit:
                raise ValueError("invalid or incomplete block")
            header = source.read(80)
            if len(header) != 80:
                raise ValueError("incomplete header")
            yield header_id(header), header[4:36], offset, size
            source.seek(offset + size)


def index_files(db, paths, tip):
    """Record positions on disk. Siblings and out-of-order records may be present."""
    inputs = []
    for path in paths:
        number = len(inputs)
        inputs.append(path)
        db.executemany("INSERT OR IGNORE INTO headers VALUES (?,?,?,?,?)",
                       ((block, prev, number, pos, size) for block, prev, pos, size in block_headers(path)))
        db.commit()
        if db.execute("SELECT 1 FROM headers WHERE id=?", (tip,)).fetchone():
            # A parent can arrive in a later file. Continue only when ancestry is incomplete.
            complete = db.execute("""
                WITH RECURSIVE branch(id,prev) AS (
                    SELECT id,prev FROM headers WHERE id=?
                    UNION ALL SELECT h.id,h.prev FROM headers h JOIN branch b ON h.id=b.prev
                ) SELECT 1 FROM branch WHERE id=? LIMIT 1
            """, (tip, GENESIS)).fetchone()
            if complete:
                return inputs
    return inputs


def extract(directory, height, block_hash, output):
    if not 0 <= height < 2**31 or not re.fullmatch("[0-9a-f]{64}", block_hash):
        raise ValueError("supply a nonnegative height and a full lowercase block hash")
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    tip = bytes.fromhex(block_hash)[::-1]
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp, ExitStack() as stack:
        db = sqlite3.connect(Path(tmp) / "headers.sqlite3")
        stack.callback(db.close)
        db.execute("CREATE TABLE headers(id BLOB PRIMARY KEY, prev BLOB, file INTEGER, pos INTEGER, size INTEGER) WITHOUT ROWID")
        db.execute("CREATE TABLE selected(height INTEGER PRIMARY KEY, id BLOB, file INTEGER, pos INTEGER, size INTEGER)")
        paths = index_files(db, sorted(directory.glob(BLOCK_FILES)), tip)
        current = tip
        for h in range(height, -1, -1):
            row = db.execute("SELECT prev,file,pos,size FROM headers WHERE id=?", (current,)).fetchone()
            if row is None or (current == GENESIS) != (h == 0):
                raise ValueError("height, block hash or parent history does not match")
            db.execute("INSERT INTO selected VALUES (?,?,?,?,?)", (h, current, *row[1:]))
            current = row[0]
        if current != bytes(32):
            raise ValueError("invalid genesis parent")

        staged = Path(tmp) / "prefix.dat"
        digest = hashlib.sha256()
        last_file = None
        source = None
        try:
            with staged.open("xb") as dest:
                for wanted, num, offset, size in db.execute("SELECT id,file,pos,size FROM selected ORDER BY height"):
                    if num != last_file:
                        if source is not None:
                            source.close()
                        source = paths[num].open("rb")
                        last_file = num
                    source.seek(offset)
                    body = source.read(size)
                    if len(body) != size or header_id(body[:80]) != wanted:
                        raise ValueError("source blocks changed during export")
                    frame = MAGIC + struct.pack("<I", size)
                    dest.write(frame)
                    dest.write(body)
                    digest.update(frame)
                    digest.update(body)
                dest.flush()
                os.fsync(dest.fileno())
            os.link(staged, output)
        finally:
            if source is not None:
                source.close()
    return digest.hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("blocks", type=Path, help="directory containing public MAZA256 blkNNNNN.dat files")
    parser.add_argument("height", type=int)
    parser.add_argument("hash", help="independently verified MAZA256 block hash at that height")
    parser.add_argument("output", type=Path, help="new bootstrap-format archive")
    args = parser.parse_args()
    print(extract(args.blocks, args.height, args.hash, args.output))
