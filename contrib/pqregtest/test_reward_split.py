"""Exercise two reward outputs, maturity, spending and fee rounding on disposable ZAP nodes."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile

from cpu import mine, relay
from demo import PrivateNode, check
from protocol import COIN, pb_address
from rpc import RpcError
from test_payu_split import FixtureKey
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut


def exercise(a, b, lab, openssl):
    faucet, exchange = [FixtureKey(openssl, lab / label) for label in ("faucet", "exchange")]
    first, second = [pb_address(key.script[2:]) for key in (faucet, exchange)]
    for duplicate in (first, faucet.address):
        try:
            a.rpc("generatetoaddress", 1, first, 65536, duplicate)
        except RpcError:
            continue
        raise AssertionError("duplicate reward script accepted")
    start = mine(a, first, 65536, second)["block"]
    relay(a, [b], start)
    subsidy = a.rpc("getcpuinfo", 1)["subsidy_payus"]
    amounts = [subsidy - subsidy * 49 // 100, subsidy * 49 // 100]
    cb = a.rpc("getblock", start, 2)["tx"][0]
    rows = cb["vout"]
    for index, key in enumerate((faucet, exchange)):
        check((int(rows[index]["value"] * COIN), rows[index]["scriptPubKey"]["hex"]) ==
              (amounts[index], key.script.hex()), "reward destination and amount")
    check(all(output["value"] == 0 for output in rows[2:]), "unexpected third reward")
    next_block = mine(b, faucet.address, 65536, exchange.address)["block"]
    relay(b, [a], next_block)

    fee = 50003
    payment = CTransaction()
    payment.nVersion = 2
    payment.vin = [CTxIn(COutPoint(int(cb["txid"], 16), i), nSequence=0xffffffff) for i in range(2)]
    payment.vout = [CTxOut(sum(amounts) - fee, faucet.script)]
    payment.wit.vtxinwit = [key.witness(payment, i, amounts[i]) for i, key in enumerate((faucet, exchange))]
    raw = payment.serialize_with_witness().hex()
    try:
        a.rpc("sendrawtransaction", raw)
    except RpcError as err:
        check("premature" in str(err).lower(), "unexpected refusal for immature rewards")
    else:
        raise AssertionError("immature reward spent")
    singles = a.mine_fixture(99, faucet.address)
    regular = a.rpc("getblock", singles[0], 2)["tx"][0]["vout"]
    check(len([r for r in regular if r["value"] > 0]) == 1, "single-payee miner changed")
    txid = a.rpc("sendrawtransaction", raw)
    tip = a.rpc("getblockheader", a.rpc("getbestblockhash"))
    a.rpc("setmocktime", tip["time"] + 120)
    block = mine(a, first, 65536, second)["block"]
    data = a.rpc("getblock", block, 2)
    check(txid in [tx["txid"] for tx in data["tx"][1:]], "both signed mature outputs were spent")
    rewards = [int(v["value"] * COIN) for v in data["tx"][0]["vout"] if v["value"] > 0]
    total = a.rpc("getcpuinfo", data["height"])["subsidy_payus"] + fee
    check(rewards == [total - total * 49 // 100, total * 49 // 100], "fee-bearing block rounding")
    print(json.dumps(dict(independent_nodes=2, split_subsidy_payus=amounts, fee_payus=fee,
                          total_rewards_with_fees=rewards, duplicate_refused=True, maturity_verified=True,
                          both_signatures_verified=True, traditional_single_output=True)))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--daemon", required=True, type=Path)
    cli.add_argument("--openssl", required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as cleanup:
        root = Path(tmp)
        nodes = []
        for name in ("a", "b"):
            directory = root / name
            directory.mkdir(mode=0o700)
            node = PrivateNode(str(args.daemon.resolve(strict=True)), directory)
            node.start()
            cleanup.callback(node.stop)
            nodes.append(node)
        exercise(*nodes, root, args.openssl)
