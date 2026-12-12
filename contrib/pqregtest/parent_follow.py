#!/usr/bin/env python3
"""Read the MAZA256 parent chain. Events are observations of public block headers."""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

from parent_archive import BLOCK_FILES, GENESIS, block_headers


def check_hash(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("expected a lowercase 32-byte block hash")
    return value


def check_height(value):
    if type(value) is not int or not 0 <= value < 2**31:
        raise ValueError("invalid block height")
    return value


@dataclass(frozen=True)
class Point:
    height: int
    hash: str

    def __post_init__(self):
        check_height(self.height)
        check_hash(self.hash)


def audit(paths, tip):
    """Walk the exact pinned ancestry, irrespective of storage order and stale blocks."""
    parents = {}
    for path in paths:
        for block, prev, _, _ in block_headers(path):
            parents[block] = prev
    digest = hashlib.sha256(b"MAZA256/ancestors-v1\0")
    current = bytes.fromhex(tip.hash)[::-1]
    for height in range(tip.height, -1, -1):
        if current not in parents or (height == 0) != (current == GENESIS):
            raise ValueError("archive diverges from the pinned height, hash or MAZA genesis")
        digest.update(current)
        current = parents[current]
    if current != bytes(32):
        raise ValueError("invalid genesis parent")
    return {"network": "MAZA256", "height": tip.height, "hash": tip.hash,
            "linked_headers": tip.height + 1, "ancestry_sha256": digest.hexdigest()}


class NodeUnavailable(RuntimeError):
    pass


class Core:
    def __init__(self, cli):
        if not cli.is_absolute():
            raise ValueError("supply the absolute path of the local MAZA Core CLI")
        self.cli = cli

    def read(self, method, *params):
        if method not in {"getblockchaininfo", "getblockhash", "getblockheader"}:
            raise ValueError("unsupported parent read")
        try:
            reply = subprocess.run([self.cli, "-rpcconnect=127.0.0.1", "-rpcclienttimeout=8",
                                    method, *params], check=True, capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as err:
            raise NodeUnavailable(f"local MAZA {method} unavailable") from err
        return reply.stdout.decode("ascii").strip()

    def at(self, height):
        return Point(height, self.read("getblockhash", str(check_height(height))))

    def tip(self):
        info = json.loads(self.read("getblockchaininfo"))
        if info["chain"] != "main" or self.at(0).hash != GENESIS[::-1].hex():
            raise ValueError("expected the MAZA256 main chain")
        if info["initialblockdownload"] is not False:
            raise NodeUnavailable("local MAZA node is still syncing")
        return Point(info["blocks"], info["bestblockhash"])

    def link(self, point):
        header = json.loads(self.read("getblockheader", point.hash))
        if Point(header["height"], header["hash"]) != point:
            raise ValueError("cursor height and hash do not identify the same block")
        confirmations = header["confirmations"]
        if type(confirmations) is not int or not (confirmations == -1 or confirmations > 0):
            raise ValueError("unexpected block confirmation count")
        if point.height == 0:
            if point.hash != GENESIS[::-1].hex() or "previousblockhash" in header:
                raise ValueError("invalid genesis cursor")
            return None, confirmations > 0
        return Point(point.height - 1, header["previousblockhash"]), confirmations > 0


def changes(node, cursor, limit=64):
    """Walk immutable parent links, then verify the selected branch before emitting."""
    target = node.tip()
    if target == cursor:
        return []
    events = []
    while len(events) < limit:
        prev, active = node.link(cursor)
        if active:
            break
        if prev is None:
            raise ValueError("parent chains have no common genesis")
        events.append(("disconnect", cursor, prev))
        cursor = prev
    end_height = min(target.height, cursor.height + limit - len(events))
    if end_height > cursor.height:
        end = target if end_height == target.height else node.at(end_height)
        block = end
        attached = []
        while block.height > cursor.height:
            prev, _ = node.link(block)
            attached.append(("connect", block, prev))
            block = prev
        # Distinct first children prove all detached descendants fall outside this branch.
        if block != cursor or (events and events[-1][1] == attached[-1][1]):
            raise NodeUnavailable("parent branch changed during lookup")
        if node.at(end.height) != end:
            raise NodeUnavailable("parent branch changed during lookup")
        events.extend(reversed(attached))
    elif not events or node.link(events[-1][1])[1]:
        # For a detach-only batch the lowest removed child must still be orphaned.
        raise NodeUnavailable("parent branch changed during lookup")
    return events


def emit(event, point, previous=None):
    result = {"network": "MAZA256", "event": event, "height": point.height, "hash": point.hash}
    if previous is not None:
        result["previous"] = previous.hash
    print(json.dumps(result, separators=(",", ":")), flush=True)


def follow(node, cursor, once):
    started = False
    while True:
        try:
            if not started:
                head = node.tip()
                if cursor is None:
                    cursor = head
                    emit("checkpoint", cursor)
                else:
                    node.link(cursor)
                started = True
            batch = changes(node, cursor)
        except NodeUnavailable as err:
            if once:
                raise
            print(str(err), file=sys.stderr, flush=True)
            time.sleep(15)
            continue
        for event, block, prev in batch:
            emit(event, block, prev)
            cursor = block if event == "connect" else prev
        if not batch:
            if once:
                return
            time.sleep(15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    scan = modes.add_parser("audit", help="link all public headers back to genesis")
    scan.add_argument("blocks", type=Path, help="immutable public MAZA256 blk files")
    scan.add_argument("height", type=int)
    scan.add_argument("hash")
    watch = modes.add_parser("follow", help="stream parent connects and disconnects")
    watch.add_argument("--after", nargs=2, metavar=("HEIGHT", "HASH"))
    watch.add_argument("--once", action="store_true", help="finish as soon as caught up")
    lookup = modes.add_parser("block", help="read a canonical parent block header reference")
    lookup.add_argument("height", type=int)
    for command in (watch, lookup):
        command.add_argument("--cli", required=True, type=Path, help="absolute path to local maza-cli")
    args = parser.parse_args()
    if args.mode == "audit":
        print(json.dumps(audit(sorted(args.blocks.glob(BLOCK_FILES)), Point(args.height, args.hash))))
        return
    node = Core(args.cli)
    if args.mode == "block":
        node.tip()
        point = node.at(args.height)
        prev, _ = node.link(point)
        if node.at(point.height) != point:
            raise NodeUnavailable("parent branch changed during lookup")
        emit("block", point, prev)
    else:
        cursor = Point(int(args.after[0]), args.after[1]) if args.after else None
        follow(node, cursor, args.once)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, NodeUnavailable) as failure:
        raise SystemExit(str(failure))
