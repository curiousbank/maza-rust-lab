#!/usr/bin/env python3
"""Exercise all three ML-DSA spending profiles on a disposable, offline ZAP node."""
import argparse
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

# Use the upstream address encoder only for the v0 mining fixture.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test/functional/test_framework"))
from segwit_addr import encode

from protocol import (COIN, GENESIS, KEY_BYTES, SIGNATURE_BYTES, SingleInputSpend,
                      h, h2, receiving_program, signature_context, sized, u32)

from rpc import LocalRPC, RpcError, open_directory

FEE = 50_000
ZERO = bytes(32)


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


class PrivateNode(LocalRPC):
    def __init__(self, binary, directory, tor_options=()):
        self.tor = bool(tor_options)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            super().__init__(directory / "chain", sock.getsockname()[1], funded=False)
        self.data.mkdir(mode=0o700, exist_ok=True)
        fd = open_directory(self.data)
        os.close(fd)
        self.args = [binary, "-zapcpu", "-datadir=" + str(self.data),
                     "-rpcport=" + str(self.port), "-assumevalid=" + GENESIS, "-listen=0", "-connect=0",
                     "-dnsseed=0", "-listenonion=0", "-upnp=0", "-par=1", "-printtoconsole=0", *tor_options]

    def start(self):
        self.process = subprocess.Popen(self.args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            for _ in range(180):
                check(self.process.poll() is None, "private node exited during startup")
                try:
                    if self.rpc("getblockhash", 0) == GENESIS:
                        check(self.rpc("getblockchaininfo")["chain"] == "zapcpu", "wrong chain")
                        check(self.rpc("getnetworkinfo")["networkactive"] == self.tor, "wrong network mode")
                        log = (self.data / "zapcpu/debug.log").read_text()
                        check("Validating signatures for all blocks." in log, "assumevalid override was honored")
                        if not self.tor:
                            self.rpc("setnetworkactive", True)
                            check(self.rpc("getnetworkinfo")["networkactive"] is False, "P2P reactivation")
                        return
                except (OSError, RpcError):
                    pass
                time.sleep(0.2)
            raise RuntimeError("private node readiness timed out")
        except BaseException:
            self.stop()
            raise

    def mine_fixture(self, count, address, observer=None):
        """Give disposable wallet fixtures realistic timestamps during accelerated mining."""
        tip = self.rpc("getblockheader", self.rpc("getbestblockhash"))
        blocks = []
        for offset in range(1, count + 1):
            timestamp = tip["time"] + offset * 120
            self.rpc("setmocktime", timestamp)
            if observer:
                observer.rpc("setmocktime", timestamp)
            blocks.extend(self.rpc("generatetoaddress", 1, address, 100000))
        check(len(blocks) == count, "fixture work budget exhausted")
        return blocks

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
        try:
            self.process.wait(30)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()



def changed_block(node, original, signed, invalid, txid):
    """Remine the fixture with a wrong signature and otherwise correct commitments."""
    check(original[80] == 2 and original.endswith(signed), "expected exactly two transactions")
    cb = original[81:-len(signed)]
    def commitment(tx):
        return h2(h2(ZERO + h2(tx)) + ZERO)
    old = b"\x6a\x24\xaa\x21\xa9\xed" + commitment(signed)
    check(cb.count(old) == 1 and cb[4:6] == b"\0\1" and cb[-38:-4] == b"\1\x20"+ZERO,
          "unexpected coinbase witness layout")
    cb = cb.replace(old, old[:6] + commitment(invalid))
    cbid = h2(cb[:4] + cb[6:-38] + cb[-4:])
    prefix = original[:36] + h2(cbid + txid) + original[68:76]
    bits = int.from_bytes(original[72:76], "little")
    target = (bits & 0x007fffff) << (8 * ((bits >> 24) - 3))
    for nonce in range(10000):
        header = prefix + u32(nonce)
        if int(node.rpc("getcpuheaderhash", header.hex()), 16) <= target:
            return header + b"\2" + cb + invalid
    raise RuntimeError("private PoW fixture exhausted")


def exercise(node, openssl, directory, level):
    keyfile = directory / "one-use.pem"
    def ssl(*args):
        return subprocess.check_output([openssl, *args], stdin=subprocess.DEVNULL)
    ssl("genpkey", "-algorithm", f"ML-DSA-{level}", "-out", str(keyfile))
    der = ssl("pkey", "-in", str(keyfile), "-pubout", "-outform", "DER")
    pk = der[-KEY_BYTES[level]:]
    pq_script = b"\x52" + sized(receiving_program(level, pk))
    def sign(digest, context=signature_context(level)):
        msg = directory / "digest.bin"
        msg.write_bytes(digest)
        return ssl("pkeyutl", "-sign", "-rawin", "-inkey", str(keyfile), "-in", str(msg),
                   "-pkeyopt", "context-string:" + context)
    rpc = node.rpc
    simple = b"\x51"
    address = encode("zapcpu", 0, h(simple))
    blocks = node.mine_fixture(101, address)
    check(len(blocks) == 101, "mining fixture failed")
    coinbase = rpc("getblock", blocks[0], 2)["tx"][0]
    value = int(coinbase["vout"][0]["value"] * COIN)
    check(value > FEE * 2, "fixture output too small")
    funding = SingleInputSpend(coinbase["txid"], value - FEE, pq_script)
    funding_id = rpc("sendrawtransaction", funding.encode([simple]).hex())
    node.mine_fixture(1, address)
    check(rpc("gettxout", funding_id, 0)["scriptPubKey"]["hex"] == pq_script.hex(), "funding script mismatch")
    spend = SingleInputSpend(funding_id, value - 2 * FEE, b"\0\x20" + h(simple))
    digest = spend.digest(pq_script, value - FEE)
    signature = sign(digest)
    check(len(signature) == SIGNATURE_BYTES[level], "unexpected signature length")
    bad_sig = bytes([signature[0] ^ 1]) + signature[1:]
    wrong_key = bytes([pk[0] ^ 1]) + pk[1:]
    cases = {
        "modified signature": [bad_sig, pk],
        "wrong public key": [signature, wrong_key],
        "wrong chain context": [sign(digest, "MAZA/other-test"), pk],
        "wrong input value": [sign(spend.digest(pq_script, value)), pk],
        "short signature": [signature[:-1], pk],
        "short key": [signature, pk[:-1]],
        "missing witness": None,
        "extra item": [signature, pk, b"x"],
    }
    changed = SingleInputSpend(funding_id, value - 2 * FEE - 1, b"\0\x20" + h(simple))
    def reject(raw, name):
        try:
            rpc("sendrawtransaction", raw.hex())
        except RpcError as err:
            check(err.args[0] == -26 and "script" in err.args[1].lower(), "unexpected rejection for "+name+": "+str(err))
        else:
            raise RuntimeError("invalid spend accepted: "+name)
    for name, witness in cases.items():
        reject(spend.encode(witness), name)
    reject(changed.encode([signature, pk]), "altered payment")
    # The rule supports native outputs only. A 160-bit script-hash wrapper is excluded.
    second = rpc("getblock", blocks[1], 2)["tx"][0]
    second_value = int(second["vout"][0]["value"] * COIN)
    wrapped_script = b"\xa9\x14" + hashlib.new("ripemd160", h(pq_script)).digest() + b"\x87"
    wrap_funding = SingleInputSpend(second["txid"], second_value - FEE, wrapped_script)
    wrap_id = rpc("sendrawtransaction", wrap_funding.encode([simple]).hex())
    node.mine_fixture(1, address)
    wrapped = SingleInputSpend(wrap_id, second_value - 2 * FEE, b"\0\x20" + h(simple), sized(pq_script))
    wrap_sig = sign(wrapped.digest(pq_script, second_value - FEE))
    reject(wrapped.encode([wrap_sig, pk]), "P2SH-wrapped v2")
    signed = spend.encode([signature, pk])
    txid = h2(spend.encode())
    check(rpc("sendrawtransaction", signed.hex()) == txid[::-1].hex(), "mempool txid mismatch")
    tip = node.mine_fixture(1, address)[0]
    check(txid[::-1].hex() in rpc("getblock", tip)["tx"], "spend missing from mined block")
    original = bytes.fromhex(rpc("getblock", tip, 0))
    rpc("invalidateblock", tip)
    bad_block = changed_block(node, original, signed, spend.encode([bad_sig, pk]), txid)
    result = rpc("submitblock", bad_block.hex())
    check(isinstance(result, str) and "script" in result.lower(), "invalid block rejection: "+str(result))
    rpc("reconsiderblock", tip)
    check(rpc("getbestblockhash") == tip and rpc("verifychain", 4, 0), "reorg or verification failed")
    return tip, len(cases)+2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", required=True, type=Path)
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5+ executable")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="maza-zapcpu-") as tmp:
        directory = Path(tmp)
        node = PrivateNode(str(args.daemon.resolve(strict=True)), directory)
        # A misdirected invocation must refuse an existing wallet/config before startup.
        for marker in ("maza.conf", "wallet.dat"):
            path = node.data / marker
            path.write_bytes(b"fixture")
            refusal = subprocess.run(node.args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=6)
            check(refusal.returncode != 0 and b"Use a dedicated zapcpu directory without a maza.conf or wallet" in refusal.stdout,
                  "missing dedicated-directory refusal")
            check(path.read_bytes() == b"fixture", "shared marker changed")
            path.unlink()
        node.start()
        try:
            rejected = 0
            for level in (44, 65, 87):
                tip, invalid = exercise(node, args.openssl, directory, level)
                rejected += invalid
        finally:
            node.stop()
        node.start()
        try:
            check(node.rpc("getbestblockhash") == tip, "restart tip mismatch")
        finally:
            node.stop()
    print(f"PASS: funded, signed, mined; {rejected} invalid spends and three invalid blocks rejected; reorg and restart verified.")


if __name__ == "__main__":
    main()
