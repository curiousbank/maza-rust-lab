"""Native CPU consensus, operator scaling and reorg tests in fresh private directories."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile

from cpu import inspect, mine, relay
from demo import PrivateNode
from farm import Farm, catch_up
from protocol import COIN, GENESIS, h, h2
from rpc import RpcError
from segwit_addr import encode


def check(value, message):
    if not value:
        raise RuntimeError(message)


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("--daemon", required=True, type=Path)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as clean:
        farm = Farm(args.daemon, Path(tmp))
        clean.callback(farm.resize, 0)
        farm.resize(2)
        a, b = farm.nodes
        config = inspect(a)
        chain = config["network"]
        genesis = a.rpc("getblockheader", GENESIS, False)
        vector = json.loads((Path(__file__).parent / "cpu-genesis.json").read_text())
        check(genesis == vector["header"] and h2(bytes.fromhex(genesis))[::-1].hex() == GENESIS, "genesis ID")
        check(a.rpc("getcpuheaderhash", genesis) == vector["work"], "genesis MinotaurX digest")
        quantities = {1:5000*COIN, 9:5000*COIN, 10:5000*COIN, 99999:5000*COIN, 100000:1000*COIN,
                      1049999:1000*COIN, 1050000:500*COIN, 8650000:195312500,
                      9600000:COIN, 60900000:COIN, 2147483647:COIN}
        for height, value in quantities.items():
            rules = a.rpc("getcpuinfo", height)
            check((rules["subsidy_payus"], rules["spacing_seconds"], rules["maturity_blocks"]) ==
                  (value, 120, 100), f"issuance at {height}")
        check(a.rpc("getdifficulty", "minotaurx") > 0, "genesis difficulty")
        try:
            a.rpc("getdifficulty", "sha256d")
        except RpcError:
            pass
        else:
            raise RuntimeError("CPU chain advertised SHA mining")
        addr = encode(chain, 0, h(b"\x6a"))
        alternate = encode(chain, 0, h(b"\x6a\x00"))
        # Build a shared prefix, then two branches with genuinely different rewards.
        first = mine(a, addr, 4096)["block"]
        relay(a, [b], first)
        short = mine(a, addr, 4096)["block"]
        longer = [mine(b, alternate, 4096)["block"] for _ in range(2)]
        catch_up(b, a, limit=1)
        catch_up(b, a, limit=1)
        check(a.rpc("getbestblockhash") == longer[-1] and a.rpc("getblockheader", short)["confirmations"] == -1, "chainwork reorg")
        c = a.rpc("getblock", first, 2)["tx"][0]["vout"]
        check(sum(v["value"] for v in c) == 5000, "native coinbase vs schedule")
        oldbits = a.rpc("getblockheader", GENESIS)["bits"]
        for _ in range(25):
            result = mine(a, addr, 65536)
            check(result["result"] == "mined", "work budget")
        hdr = a.rpc("getblockheader", a.rpc("getbestblockhash"))
        check(int(hdr["bits"],16) < int(oldbits,16) and hdr["powtype"] == "minotaurx", "fast blocks must harden target")
        stats = a.rpc("getmininginfo")
        check(stats["powalgo"] == "minotaurx" and a.rpc("getnetworkhashps", 12, -1, "minotaurx") > 0, "mining telemetry")
        farm.resize(3)
        for _ in range(3): farm.sync()
        farm.resize(1)
        mine(a, addr, 65536)
        farm.resize(3)
        farm.sync()
        check(all(n.rpc("getbestblockhash")==a.rpc("getbestblockhash") for n in farm.nodes),"replica resume")
        print(json.dumps(dict(network=chain, height=a.rpc("getblockcount"), peers_simulated=3,
                              initial_bits=oldbits, adjusted_bits=hdr["bits"], subsidy_boundaries=len(quantities),
                              reorg=True, farm_resize_restart=True, pow_vector=True)))


if __name__ == "__main__":
    main()
