#!/usr/bin/env python3
"""Operate a local CPU research node or run a disposable multi-node exercise."""
import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import json
from pathlib import Path
import sys
import tempfile
import time

from demo import PrivateNode
from protocol import COIN, destination, h
from rpc import LocalRPC, RpcError, chain_directory
from segwit_addr import encode


DEFAULT_RPC = 31443


def positive(maximum):
    def parse(text):
        value = int(text)
        if not 1 <= value <= maximum:
            raise argparse.ArgumentTypeError(f"expected 1 to {maximum}")
        return value
    return parse


def inspect(node):
    info = node.verify_chain()
    rules = node.rpc("getcpuinfo")
    if rules["algorithm"] != "MinotaurX" or rules["chain"] != info["chain"]:
        raise ValueError("CPU network rules unavailable")
    return dict(network=info["chain"], height=info["blocks"], headers=info["headers"],
                tip=info["bestblockhash"], chainwork=info["chainwork"],
                peers=node.rpc("getconnectioncount"), rules=rules)


@contextmanager
def mining_lock(datadir, *, funded=False):
    with chain_directory(datadir, funded=funded) as directory:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def mine(node, address, tries):
    state = inspect(node)
    if state["height"] != state["headers"]:
        raise ValueError("wait for the node to validate its known headers")
    recipient = node.rpc("validateaddress", address)
    if not recipient["isvalid"]:
        raise ValueError("reward address is invalid for this network")
    if node.funded and recipient.get("scriptPubKey") != destination(address, funded=True, allow_witness_v0=True).hex():
        raise ValueError("The node and miner disagree on the ZAP payout script")
    hashes = node.rpc("generatetoaddress", 1, address, tries)
    if not hashes:
        return {"result": "work_budget_exhausted"}
    block = node.rpc("getblockheader", hashes[0])
    if node.funded:
        coinbase = node.rpc("getblock", hashes[0], 2)["tx"][0]
        payouts = [out for out in coinbase["vout"] if out["value"] != 0]
        if (len(payouts) != 1 or payouts[0]["scriptPubKey"]["hex"] != recipient["scriptPubKey"]
                or payouts[0]["value"] * COIN < state["rules"]["subsidy_payus"]):
            raise ValueError("Mined reward differs from the selected ZAP receiver; stop mining")
    return dict(result="mined" if block["confirmations"] > 0 else "stale",
                height=block["height"], block=hashes[0], bits=block["bits"])


def relay(source, replicas, block):
    raw = source.rpc("getblock", block, 0)
    for node in replicas:
        if node is source:
            continue
        result = node.rpc("submitblock", raw)
        if result not in (None, "duplicate") or node.rpc("getbestblockhash") != block:
            raise RuntimeError(f"validator did not adopt block ({result})")


def lab(args):
    with tempfile.TemporaryDirectory(prefix="maza-cpu-") as directory, ExitStack() as cleanup:
        nodes = []
        for index in range(args.nodes):
            path = Path(directory) / str(index)
            path.mkdir(mode=0o700)
            node = PrivateNode(str(args.daemon.resolve(strict=True)), path)
            node.start()
            cleanup.callback(node.stop)
            nodes.append(node)
        state = inspect(nodes[0])
        start = time.monotonic()
        address = encode(state["network"], 0, h(b"\x6a"))
        for height in range(1, args.blocks + 1):
            source = nodes[(height - 1) % len(nodes)]
            result = mine(source, address, args.tries)
            if result["result"] != "mined":
                raise RuntimeError(f"height {height}: {result['result']}; rerun with more --tries")
            relay(source, nodes, result["block"])
        tips = [inspect(node) for node in nodes]
        if len({(tip["height"], tip["tip"], tip["chainwork"]) for tip in tips}) != 1:
            raise RuntimeError("node tips did not converge")
        return dict(network=state["network"], nodes=len(nodes), blocks=args.blocks,
                    seconds=round(time.monotonic()-start, 3), transport="isolated local block relay",
                    tip=tips[0]["tip"], chainwork=tips[0]["chainwork"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("lab", help="start independent disposable nodes; relay and verify blocks")
    demo.add_argument("--daemon", type=Path, required=True)
    demo.add_argument("--nodes", type=positive(8), default=2)
    demo.add_argument("--blocks", type=positive(32), default=3)
    demo.add_argument("--tries", type=positive(65536), default=4096)
    for name in ("status", "mine"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--datadir", type=Path, required=True, help="base directory of your own running CPU node")
        cmd.add_argument("--network", choices=("zapcpu", "zap"), default="zapcpu")
        cmd.add_argument("--port", type=positive(65535))
        if name == "mine":
            cmd.add_argument("--reward", required=True, help="receiving address on this educational network")
            cmd.add_argument("--tries", type=positive(65536), default=64, help="maximum attempts per work batch")
            cmd.add_argument("--batches", type=positive(10000), default=1)
            cmd.add_argument("--rest", type=positive(3600), default=2, help="idle seconds between batches")
    args = parser.parse_args()
    if args.command == "lab":
        print(json.dumps(lab(args)))
        return
    funded = args.network == "zap"
    node = LocalRPC(args.datadir, args.port or (33443 if funded else DEFAULT_RPC), funded=funded)
    if args.command == "status":
        print(json.dumps(inspect(node)))
        return
    # Lock the existing private chain directory (no wallet or lock file is created).
    node.verify_chain()
    with mining_lock(args.datadir, funded=funded):
        for index in range(args.batches):
            if index:
                time.sleep(args.rest)
            print(json.dumps(mine(node, args.reward, args.tries)), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, RpcError, KeyboardInterrupt) as err:
        sys.exit(str(err) or "stopped")
