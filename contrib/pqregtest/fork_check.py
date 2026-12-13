"""Match public MAZA record names to inherited outputs on the local ZAP chain."""
from collections import Counter
from contextlib import contextmanager
from decimal import Decimal
import http.client
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import time

from protocol import COIN
from rpc import LocalRPC, RpcError, open_directory, private_bytes

CHAIN_ID = "3219f15d1402299a6604242d8543ce057895440cf589c9af14ad83a8b95a3051"
GENESIS = "00000c7c73d8ce604178dae13f0fc6ec0be3275614366d44b1b4b5c6e238c60c"
CUTOFF = 4510630
PARENT = "f046ea16ab61ba9df91393700b482d751de65121ea5909692b3241d4808512be"
CHILD = "cacc9ef8aac033e321ec25df5137481b7dc6a2f4fcede10eb2caf913e9cdbbef"
HASH = re.compile("[0-9a-f]{64}")
P2PKH = re.compile("76a914([0-9a-f]{40})88ac")
MAX_RECORDS = 100_000


class CheckError(ValueError):
    """Safe to display without paths, RPC content or wallet data."""


def require(test, message="Inconsistent node data. No result."):
    if not test:
        raise CheckError(message)


@contextmanager
def owned_file(path, *, executable=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1 and
                not s.st_mode & 0o7077 and 0 < s.st_size <= 512 << 20 and
                bool(s.st_mode & 0o100) == executable,
                "Use an owner-only, single-link backup and a locally built private reader.")
        yield fd
        after = os.fstat(fd)
        require((s.st_size, s.st_ctime_ns) == (after.st_size, after.st_ctime_ns),
                "Input changed during the check. Use a clean offline copy.")
    finally:
        os.close(fd)


def reader_output(reader, backup):
    # Only two read-only files in the sandbox. No home, node cookie, network or inherited stdin.
    args = ["/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent",
            "--new-session", "--clearenv", "--cap-drop", "ALL",
            "--ro-bind-fd", str(reader), "/reader", "--ro-bind-fd", str(backup), "/backup",
            "--remount-ro", "/", "/reader"]
    end = time.monotonic() + 45
    data = bytearray()
    with subprocess.Popen(args, pass_fds=(reader, backup), env={}, stdin=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, stdout=subprocess.PIPE) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    require(sel.select(max(0, end - time.monotonic())), "Backup check timed out.")
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                    require(len(data) <= 33 * MAX_RECORDS, "Too many wallet records.")
            require(proc.wait(timeout=max(0, end - time.monotonic())) == 0,
                    "Reader failed. Check bubblewrap, the reader build and the Berkeley DB backup.")
        finally:
            if proc.poll() is None:
                proc.kill()
    return data


def records(data):
    keys, txids = set(), set()
    pos = 0
    while pos < len(data):
        tag = data[pos]
        if tag == ord('K'):
            keys.add(data[pos + 1:pos + 21].hex())
            pos += 21
        elif tag == ord('T'):
            txids.add(data[pos + 1:pos + 33][::-1].hex())
            pos += 33
        else:
            raise CheckError("Unexpected reader data.")
    require(pos == len(data) and len(keys) + len(txids) <= MAX_RECORDS, "Invalid reader data.")
    require(keys, "No supported public key records found. Watches alone do not qualify.")
    return keys, txids


def read_backup(path):
    require(path.name != "wallet.dat", "Use a differently named offline copy, never the live wallet.")
    with owned_file(path) as backup, owned_file(Path(__file__).with_name("maza-records"), executable=True) as reader:
        data = reader_output(reader, backup)
    return records(data)


class ForkRPC(LocalRPC):
    """Only these reads can reach the funded network. The lab client remains separate."""
    def _cookie(self):
        base = open_directory(self.data)
        try:
            chain = open_directory("zap", dir_fd=base)
            try:
                cookie = private_bytes(".cookie", 75, dir_fd=chain)
            finally:
                os.close(chain)
        finally:
            os.close(base)
        require(re.fullmatch(rb"__cookie__:[0-9a-f]{64}", cookie), "Invalid local ZAP cookie.")
        return cookie

    def rpc(self, method, *params):
        require(method in {"getblockchaininfo", "getconnectioncount", "getblockhash", "getblockheader",
                           "getblock", "getrawtransaction", "gettxout"} and
                type(self.port) is int and 1 <= self.port <= 65535, "Unsupported RPC request.")
        return super().rpc(method, *params)

    def verify_chain(self):
        info = self.rpc("getblockchaininfo")
        require(info["chain"] == "zap" and info["chainid"] == CHAIN_ID and
                info["parentheight"] == CUTOFF and info["parenthash"] == PARENT and
                self.rpc("getblockhash", 0) == GENESIS and self.rpc("getblockhash", CUTOFF) == PARENT and
                self.rpc("getblockhash", CUTOFF + 1) == CHILD, "Expected the live ZAP fork.")
        height, tip = info["blocks"], info["bestblockhash"]
        peers = self.rpc("getconnectioncount")
        require(type(height) is int and height > CUTOFF and info["headers"] == height and
                info["initialblockdownload"] is False and info["pruned"] is False and
                type(peers) is int and peers > 0 and HASH.fullmatch(tip),
                "Wait for a connected, synchronized, unpruned ZAP node.")
        header = self.rpc("getblockheader", tip)
        require(header["hash"] == tip and header["height"] == height and header["confirmations"] == 1 and
                type(header["time"]) is int and -600 <= time.time() - header["time"] <= 3600,
                "The local ZAP tip is stale or inconsistent.")
        return height, tip


def confirmed_height(node, tx, expected, height):
    require(tx["txid"] == expected and HASH.fullmatch(tx["blockhash"]))
    header = node.rpc("getblockheader", tx["blockhash"])
    h = header["height"]
    require(header["hash"] == tx["blockhash"] and type(h) is int and 0 <= h <= height and
            header["confirmations"] == tx["confirmations"] == height - h + 1 and
            node.rpc("getblockhash", h) == tx["blockhash"], "Transaction is outside the active chain.")
    return h


def receipt_inputs(node, receipt, height):
    if receipt is None:
        return set()
    require(HASH.fullmatch(receipt), "Expected a ZAP receipt transaction ID.")
    tx = node.rpc("getrawtransaction", receipt, True)
    require(confirmed_height(node, tx, receipt, height) > CUTOFF, "Receipt must be a confirmed ZAP spend.")
    inputs = set()
    for entry in tx["vin"]:
        name = entry["txid"], entry["vout"]
        require(HASH.fullmatch(name[0]) and type(name[1]) is int and name[1] >= 0 and name not in inputs)
        inputs.add(name)
    require(inputs, "Receipt has no spend inputs.")
    return inputs


def payus(value):
    require(type(value) in (int, Decimal) and 0 <= value < (1 << 63) // COIN)
    if type(value) is Decimal:
        require(-8 <= value.as_tuple().exponent <= 11, "Invalid coin precision.")
    numerator, denominator = value.as_integer_ratio()
    whole, remainder = divmod(numerator * COIN, denominator)
    require(remainder == 0, "Invalid fractional payu.")
    return whole


def classify(node, ref, output, confirmations, tip, spent):
    coin = node.rpc("gettxout", *ref, False)
    if coin is None:
        # An absent coin could have been spent before the fork. No claim of payment.
        return "spent_by_receipt" if ref in spent else "absent_at_tip"
    require(ref not in spent)
    visible = node.rpc("gettxout", *ref, True)
    for current in (coin, visible):
        if current is not None:
            require(current["bestblock"] == tip and current["confirmations"] == confirmations and
                    payus(current["value"]) == payus(output["value"]) and
                    current["scriptPubKey"]["hex"] == output["scriptPubKey"]["hex"])
    return "pending_spend" if visible is None else "unspent"


def scan(node, keys, txids, *, receipt=None, details=False):
    require(txids, "No transaction history. Supply a pre-fork --funding-tx or use a later backup.")
    require(len(txids) <= MAX_RECORDS and all(HASH.fullmatch(t) for t in txids))
    height, tip = node.verify_chain()
    # Prove historical lookup is available before treating RPC -5 as a missing record.
    parent_tx = node.rpc("getblock", PARENT, 1)["tx"][0]
    require(HASH.fullmatch(parent_tx) and
            confirmed_height(node, node.rpc("getrawtransaction", parent_tx, True), parent_tx, height) == CUTOFF,
            "Historical lookup failed. A full ZAP transaction index is required.")
    spent = receipt_inputs(node, receipt, height)
    counts, amounts = Counter(), Counter()
    rows = []
    for txid in sorted(txids):
        try:
            tx = node.rpc("getrawtransaction", txid, True)
        except RpcError as error:
            if error.args[0] != -5:
                raise
            counts["unresolved_transactions"] += 1
            continue
        if not tx.get("blockhash"):
            counts["unresolved_transactions"] += 1
            continue
        h = confirmed_height(node, tx, txid, height)
        if h > CUTOFF:
            counts["later_transactions"] += 1
            continue
        require(isinstance(tx["vout"], list) and tx["vout"])
        for n, output in enumerate(tx["vout"]):
            require(type(output["n"]) is int and output["n"] == n)
            match = P2PKH.fullmatch(output["scriptPubKey"]["hex"])
            if not match or match[1] not in keys:
                continue
            ref = txid, n
            state = classify(node, ref, output, height - h + 1, tip, spent)
            counts[state] += 1
            amounts[state] += payus(output["value"])
            if details:
                rows.append(dict(txid=txid, vout=n, status=state, payus=payus(output["value"])))
    require(node.verify_chain() == (height, tip), "ZAP tip changed. Run the check again.")
    whole, fraction = divmod(amounts["unspent"], COIN)
    result = dict(chain="zap", chainid=CHAIN_ID, fork_height=CUTOFF, checked_height=height, tip=tip,
                  history_transactions=len(txids), counts=dict(counts),
                  lookup="partial" if counts["unresolved_transactions"] else "checked",
                  matched_unspent_zap=f"{whole}.{fraction:08d}",
                  pending_spend_payus=amounts["pending_spend"],
                  scope="P2PKH matches in this history only. No proof of key control or payment.")
    if receipt:
        result["receipt_matched_inputs"] = counts["spent_by_receipt"]
    if details:
        result["outputs"] = rows
    return result


def check_backup(args):
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        require(os.getuid() == os.geteuid() != 0, "Run as the owner of the private backup.")
        keys, txids = read_backup(args.wallet_copy)
        return scan(ForkRPC(args.datadir, args.rpcport), keys, set(args.funding_tx) or txids,
                    receipt=args.receipt, details=args.details)
    except CheckError:
        raise
    except (ImportError, OSError, RpcError, ValueError, TypeError, KeyError, IndexError, AttributeError,
            ArithmeticError, http.client.HTTPException, subprocess.SubprocessError):
        raise CheckError("Check incomplete. Verify the private backup, reader and local indexed ZAP node.") from None
