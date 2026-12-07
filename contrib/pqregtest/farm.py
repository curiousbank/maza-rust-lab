"""Manage a bounded set of local CPU validators from an interactive terminal."""
import argparse
from contextlib import ExitStack, nullcontext
import curses
import fcntl
import os
from pathlib import Path
import time

from cpu import DEFAULT_RPC, inspect, mine, mining_lock, positive
from demo import PrivateNode
from rpc import LocalRPC, RpcError, open_directory

MAX_NODES = 8


def catch_up(primary, replica, limit=16):
    tip = primary.rpc("getblockchaininfo")
    local = replica.rpc("getblockchaininfo")
    if local["bestblockhash"] == tip["bestblockhash"]:
        return
    if int(local["chainwork"], 16) >= int(tip["chainwork"], 16):
        return  # Keep a valid equal-work branch until the primary has more work.
    height = local["blocks"]
    if height > tip["blocks"] or primary.rpc("getblockhash", height) != local["bestblockhash"]:
        # A previous batch may have downloaded the winning side branch without
        # activating it yet. Resume at the last full block the replica holds.
        left, right = 0, tip["blocks"]
        while left < right:
            middle = (left + right + 1) // 2
            try:
                replica.rpc("getblock", primary.rpc("getblockhash", middle), 1)
            except RpcError as err:
                if err.args[0] != -5:
                    raise
                right = middle - 1
            else:
                left = middle
        height = left
    end = min(tip["blocks"], height + limit)
    for block_height in range(height + 1, end + 1):
        block = primary.rpc("getblockhash", block_height)
        result = replica.rpc("submitblock", primary.rpc("getblock", block, 0))
        if result not in (None, "duplicate", "inconclusive"):
            raise RuntimeError(f"replica refused height {block_height}: {result}")
    if end == tip["blocks"] and primary.rpc("getbestblockhash") == tip["bestblockhash"]:
        if replica.rpc("getbestblockhash") != tip["bestblockhash"]:
            raise RuntimeError("replica did not adopt the greater-work tip")


class Farm:
    def __init__(self, binary, root, primary=None):
        self.binary = str(binary.resolve(strict=True))
        self.root = root
        self.external = primary
        self.nodes = []

    @property
    def primary(self):
        return self.external or self.nodes[0]

    def resize(self, desired):
        while len(self.nodes) < desired:
            directory = self.root / f"node-{len(self.nodes) + 1}"
            directory.mkdir(mode=0o700, exist_ok=True)
            os.close(open_directory(directory))
            node = PrivateNode(self.binary, directory)
            node.args.extend(["-dbcache=16", "-maxmempool=8", "-maxconnections=4"])
            node.start()
            self.nodes.append(node)
        while len(self.nodes) > desired:
            self.nodes[-1].stop()
            self.nodes.pop()

    def sync(self):
        for replica in self.nodes:
            if replica is not self.primary:
                catch_up(self.primary, replica)


def panel(screen, farm, args):
    screen.keypad(True)
    screen.timeout(500)
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    farm.resize(args.nodes)
    with mining_lock(farm.primary.data) if args.reward else nullcontext():
        show_nodes(screen, farm, args)


def show_nodes(screen, farm, args):
    next_work = 0
    outcome = "Validation only. Supply --reward to mine with one CPU worker."
    while True:
        farm.sync()
        if args.reward and (not farm.external or farm.primary.rpc("getconnectioncount") > 0) and time.monotonic() >= next_work:
            result = mine(farm.primary, args.reward, args.tries, args.exchange)
            outcome = result["result"]
            next_work = time.monotonic() + args.rest
        tip = inspect(farm.primary)
        lines = ["QP / Quantum Pinball", tip["network"].upper() + "  /  MinotaurX",
                 f"Local nodes   {len(farm.nodes)} / {MAX_NODES}",
                 f"Primary tip   {tip['height']}   |   P2P peers   {tip['peers']}",
                 f"Reward        {tip['rules']['subsidy_payus'] / 100000000:g} at height {tip['rules']['height']}",
                 outcome, "↑ or +  add     ↓ or -  stop one     q  quit"]
        for i, node in enumerate(farm.nodes, 1):
            lines.append(f"Node {i}   height {node.rpc('getblockcount')}")
        screen.erase()
        rows, columns = screen.getmaxyx()
        for i, line in enumerate(lines[:max(0, rows-1)]):
            screen.addnstr(i, 0, line, max(0, columns-1))
        screen.refresh()
        key = screen.getch()
        if key in (ord("q"), 27):
            return
        if key in (curses.KEY_UP, ord("+")):
            farm.resize(min(MAX_NODES, len(farm.nodes) + 1))
        if key in (curses.KEY_DOWN, ord("-")):
            farm.resize(max(1, len(farm.nodes) - 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--nodes", type=positive(MAX_NODES), default=1)
    parser.add_argument("--primary-datadir", type=Path, help="follow your own running Tor-enabled CPU node")
    parser.add_argument("--port", type=positive(65535), default=DEFAULT_RPC)
    parser.add_argument("--reward", help="opt in to one bounded miner using this CPU-chain address")
    parser.add_argument("--exchange", help="send 49%% of each block reward to this second wallet")
    parser.add_argument("--tries", type=positive(65536), default=64)
    parser.add_argument("--rest", type=positive(3600), default=2)
    args=parser.parse_args()
    if args.exchange is not None and not args.reward:
        parser.error("--exchange requires --reward")
    os.umask(0o077)
    args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with ExitStack() as cleanup:
        fd=open_directory(args.state)
        cleanup.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        primary=None
        if args.primary_datadir:
            primary=LocalRPC(args.primary_datadir, args.port)
            primary.verify_chain()
        farm=Farm(args.daemon, args.state, primary)
        cleanup.callback(farm.resize, 0)
        curses.wrapper(panel, farm, args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
