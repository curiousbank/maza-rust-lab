#!/usr/bin/python3 -ISB
"""Opt-in foreground tools for one Linux ZAP node. No custody or autostart."""
import argparse
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

if os.getuid() == 0 or os.geteuid() != os.getuid():
    sys.exit("Run as a normal user.")
os.umask(0o077)

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "contrib/pqregtest"))
import protocol

NETWORK = json.loads((ROOT / "doc/zap-network.json").read_text())
BIN = ROOT / "build-live/src"
HOME = Path.home()
DATA = HOME / ".zap-solo"
ARGS = ["-zap", f"-datadir={DATA}", "-rpcport=33443"]
ONION = re.compile(r"[a-z2-7]{56}\.onion")
HASH = re.compile("[a-f0-9]{64}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def directory():
    DATA.mkdir(mode=0o700, exist_ok=True)
    info = DATA.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700,
            "Use a private, user-owned ~/.zap-solo directory.")
    for path in DATA.iterdir():
        require(path.name == "zap" and not path.is_symlink() and path.is_dir(),
                "Unexpected file in the ZAP data directory. Inspect it before proceeding.")


def rpc(method, *args):
    output = subprocess.run([BIN / "maza-cli", *ARGS, method, *map(str, args)],
                            text=True, capture_output=True, timeout=75, check=False)
    require(output.returncode == 0, f"{method} unavailable. Check your local node and sync status.")
    text = output.stdout.strip()
    return text if method == "getblockhash" else json.loads(text, parse_float=Decimal)


def payout(address, call):
    program = protocol.pb_program(address, test=False)
    canonical = protocol.address(program, funded=True)
    script = "5220" + program.hex()
    info = call("validateaddress", canonical)
    require(info["isvalid"] is True and info["pb_address"] == address
            and info["scriptPubKey"] == script, "Local payout verification failed.")
    return canonical, script


def verify_chain(call):
    parent, child = NETWORK["parent"], NETWORK["first_child"]
    state = call("getblockchaininfo")
    require((state["chain"], state["chainid"], state["parentheight"], state["parenthash"])
            == ("zap", NETWORK["chainid"], parent["height"], parent["hash"]),
            "Wrong network or fork.")
    require(state["blocks"] >= child["height"], "Sync through the fork before mining.")
    require(call("getblockhash", 0) == NETWORK["genesis"]
            and call("getblockhash", parent["height"]) == parent["hash"]
            and call("getblockhash", child["height"]) == child["hash"], "Unexpected chain history.")


def ready_tip(call):
    info = call("getblockchaininfo")
    height, tip = info["blocks"], info["bestblockhash"]
    require(info["chainid"] == NETWORK["chainid"] and info["chain"] == "zap"
            and height == info["headers"] and height >= NETWORK["first_child"]["height"]
            and info["initialblockdownload"] is False and HASH.fullmatch(tip)
            and 0 <= time.time() - info["mediantime"] < 3600, "Tip is stale or still syncing.")
    peers = call("getpeerinfo")
    require(any(p["inbound"] is False and p["version"] == 70015
                and ONION.fullmatch(p["addr"].split(":")[0])
                and 0 <= time.time() - p["lastrecv"] <= 300
                and height - 1 <= p.get("synced_headers", -1) <= height
                for p in peers), "Waiting for a current outbound Tor peer.")
    return height, tip


def batch(call, address, script, height, parent):
    found = call("generatetoaddress", 1, address, 1024, parent)
    if found == []:
        return None
    require(isinstance(found, list) and len(found) == 1 and HASH.fullmatch(found[0]),
            "Unexpected result. Inspect the node before continuing.")
    block = call("getblock", found[0], 2)
    reward = block["tx"][0]
    require(block["previousblockhash"] == parent and block["height"] == height + 1
            and "coinbase" in reward["vin"][0] and reward["vout"][0]["value"] > 0
            and reward["vout"][0]["scriptPubKey"]["hex"] == script
            and call("getblockhash", height + 1) == found[0],
            "Block or payout mismatch. Stop and inspect the local ledger.")
    return found[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("install", help="Compile locally. No services are started.")
    node = actions.add_parser("node", help="Run the foreground validator via local Tor.")
    node.add_argument("--peer", required=True, action="append")
    node.add_argument("--socks-port", type=int, default=9050)
    actions.add_parser("status", help="Show local sync progress.")
    for command in ("check", "mine"):
        sub = actions.add_parser(command)
        sub.add_argument("--to", required=True, help="Your public pb receiving address")
        if command == "mine":
            sub.add_argument("--minutes", type=int, required=True)
    opts = parser.parse_args()
    if opts.action == "install":
        os.execv("/bin/bash", ["bash", str(ROOT / "build-zap")])
    directory()
    if opts.action == "node":
        require(1 <= opts.socks_port <= 65535 and len(opts.peer) <= 8
                and all(ONION.fullmatch(peer) for peer in opts.peer),
                "Supply a local SOCKS port and bare Tor v3 peer names.")
        cmd = [str(BIN / "mazad"), *ARGS, "-server=1", "-port=33444", "-pqtor",
               f"-pqsocksport={opts.socks_port}", "-disablewallet", "-assumevalid=0",
               "-txindex=1", "-par=1", "-dbcache=224", "-maxconnections=17",
               "-persistmempool=0", *["-pqpeer=" + peer for peer in opts.peer]]
        os.nice(10)
        os.execv(cmd[0], cmd)
    if opts.action == "status":
        state = rpc("getblockchaininfo")
        print("ZAP local blocks:", state["blocks"], "headers:", state["headers"],
              "peers:", len(rpc("getpeerinfo")))
        return
    verify_chain(rpc)
    address, script = payout(opts.to, rpc)
    height, _ = ready_tip(rpc)
    print(f"ZAP block {height:,} · reward destination {opts.to}", flush=True)
    if opts.action == "check":
        return
    require(1 <= opts.minutes <= 60, "Choose 1 to 60 minutes.")
    lock = os.open(DATA, os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    print("Solo mining on this computer. Ctrl-C stops requesting work.", flush=True)
    deadline = time.monotonic() + opts.minutes * 60
    while time.monotonic() < deadline:
        height, tip = ready_tip(rpc)
        for sensor in Path("/sys/class/thermal").glob("thermal_zone*/temp"):
            if os.access(sensor, os.R_OK):
                require(int(sensor.read_text()) < 85000, "Temperature limit reached.")
        if time.monotonic() >= deadline:
            break
        block = batch(rpc, address, script, height, tip)
        if block:
            print(f"Local block {height + 1:,} · {block} · waiting for network confirmations", flush=True)
        time.sleep(0.25)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        sys.exit(f"Stopped. {error}")
    except (KeyError, TypeError, IndexError):
        sys.exit("Stopped. Unexpected local node response.")
    except KeyboardInterrupt:
        sys.exit(130)
