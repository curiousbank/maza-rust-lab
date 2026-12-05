#!/usr/bin/env python3
"""Exercise the public wallet commands against disposable native research nodes."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from demo import PrivateNode, check
from protocol import (COIN, GENESIS, SingleInputSpend, address, destination, h, h2,
                      receiving_program, record_script, read_record, signature_context, spki_prefix)
from rpc import RpcError, private_bytes, research_cookie


def until(predicate, label, timeout=100):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.25)
    raise RuntimeError("Timed out waiting for " + label)


def check_vectors(exe, lab):
    fixtures = json.loads(Path(__file__).with_name("vectors.json").read_text())
    check(fixtures["genesis"] == GENESIS, "vector genesis")
    check([v["level"] for v in fixtures["vectors"]] == [44, 65, 87], "vector profiles")
    for case in fixtures["vectors"]:
        level = case["level"]
        pub = bytes.fromhex(case["public_key_hex"])
        sig = bytes.fromhex(case["signature_hex"])
        addr = address(receiving_program(level, pub))
        check(addr == case["address"] and signature_context(level) == case["context"], "vector identity")
        tx = SingleInputSpend(case["prev_txid"], case["input_payus"]-case["fee_payus"],
                              destination(case["destination"]), vout=case["vout"],
                              record=bytes.fromhex(case["record_script_hex"]))
        digest = tx.digest(destination(addr), case["input_payus"])
        check(digest.hex() == case["digest_hex"] and h2(tx.encode())[::-1].hex() == case["txid"] and
              h2(tx.encode([sig, pub]))[::-1].hex() == case["wtxid"], "vector serialization mismatch")
        (lab/"public.der").write_bytes(spki_prefix(level) + pub)
        (lab/"sig").write_bytes(sig)
        (lab/"digest").write_bytes(digest)
        subprocess.run([exe, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                        "-inkey", str(lab/"public.der"), "-sigfile", str(lab/"sig"), "-in", str(lab/"digest"),
                        "-pkeyopt", "context-string:"+case["context"]], check=True, stdout=subprocess.DEVNULL)


def check_private_files(lab):
    data = lab / "file-check"
    data.mkdir()
    chain = data / "pqregtest"
    chain.mkdir()
    cookie = chain / ".cookie"
    cookie.write_bytes(b"__cookie__:" + b"0"*64)
    check(research_cookie(data) == cookie.read_bytes(), "valid cookie")
    outside = data / "fixture-file"
    cookie.rename(outside)
    cookie.symlink_to(outside)
    for reader in (lambda: research_cookie(data), lambda: private_bytes(cookie, 16384)):
        try:
            reader()
        except OSError:
            pass
        else:
            raise RuntimeError("symlink accepted")
    cookie.unlink()
    for content, mode in ((b"invalid", 0o600), (b"x"*76, 0o600), (outside.read_bytes(), 0o644)):
        cookie.write_bytes(content)
        cookie.chmod(mode)
        try:
            research_cookie(data)
        except ValueError:
            pass
        else:
            raise RuntimeError("unsafe or malformed cookie accepted")


def exercise(args, lab, origin, observer):
    password = secrets.token_hex(24).encode() + b"\n"

    def wallet(*argv, fail=False, secret=password):
        command = [sys.executable, "-B", str(Path(__file__).with_name("wallet.py")), "--openssl", args.openssl,
                   "--passphrase-stdin", *map(str, argv)]
        result = subprocess.run(command, input=secret, capture_output=True, timeout=40)
        if fail:
            check(result.returncode != 0 and not result.stdout, "expected wallet refusal")
        elif result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace"))
        return result.stdout.decode().strip()

    keys, addresses = {}, {}
    for level in (44, 65, 87):
        key = lab / f"key-{level}.pem"
        options = [] if level == 65 else ["--level", level]
        addr = wallet("new", "--key", key, *options)
        check(key.stat().st_mode & 0o777 == 0o600, "private key permissions")
        original = key.read_bytes()
        wallet("new", "--key", key, "--level", 87, fail=True)
        check(key.read_bytes() == original, "existing key replaced")
        # Recover using a backup alone, in a separate directory.
        restored = lab / "restored" / key.name
        shutil.copy2(key, restored)
        key.unlink()
        check(wallet("receive", "--key", restored) == addr, "restored address differs")
        wallet("receive", "--key", restored, secret=b"wrong passphrase\n", fail=True)
        check(origin.rpc("validateaddress", addr)["scriptPubKey"] == destination(addr).hex(), "native address mismatch")
        keys[level], addresses[level] = restored, addr

    # Old checksums and unrecognized profiles must not produce payable addresses.
    from segwit_addr import encode
    program = destination(addresses[87])[2:]
    for invalid in (encode("pqmaza", 2, program), address(bytes([65])+h(b"x")), address(bytes([99])+h(b"x"))):
        check(not origin.rpc("validateaddress", invalid)["isvalid"], "invalid receiving address accepted")
    file = lab / "note.bin"
    file.write_bytes(bytes(range(32)))
    message = "MAZA science 🧪"
    for payer, recipient in ((44, 65), (65, 87), (87, 44)):
        block = origin.rpc("generatetoaddress", 101, addresses[payer])[0]
        funding = origin.rpc("getblock", block, 2)["tx"][0]
        args_spend = ["spend", "--datadir", origin.data, "--rpcport", origin.port, "--txid", funding["txid"],
                      "--vout", 0, "--to", addresses[recipient], "--fee-payus", 50000]
        wallet(*args_spend, "--key", keys[recipient], fail=True)
        if payer == 44:
            wallet(*args_spend, "--key", keys[payer], "--message", "x"*76, fail=True)
        payload = ["--inscribe", file, "--media-type", "application/octet-stream"] if payer == 87 else ["--message", message]
        signed = wallet(*args_spend, "--key", keys[payer], *payload)
        parsed = origin.rpc("decoderawtransaction", signed)
        check(parsed["vout"][0]["scriptPubKey"]["hex"] == destination(addresses[recipient]).hex(), "wrong destination")
        fee = (funding["vout"][0]["value"] - parsed["vout"][0]["value"]) * COIN
        check(fee == 50000, "fee mismatch")
        # A signed note/file cannot be swapped for different bytes while keeping the payment.
        changed = SingleInputSpend(funding["txid"], int(parsed["vout"][0]["value"] * COIN),
                                   destination(addresses[recipient]), record=record_script("message", b"altered"))
        witness = [bytes.fromhex(item) for item in parsed["vin"][0]["txinwitness"]]
        try:
            origin.rpc("sendrawtransaction", changed.encode(witness).hex())
        except RpcError as error:
            check(error.args[0] == -26 and "script" in error.args[1].lower(), "unexpected record refusal")
        else:
            raise RuntimeError("Modified signed record accepted")
        check(parsed["txid"] not in origin.rpc("getrawmempool"), "sign-only submitted a transaction")
        txid = wallet(*args_spend, "--key", keys[payer], *payload, "--submit")
        check(txid == parsed["txid"], "signed and submitted outputs differ")
        tip = origin.rpc("generatetoaddress", 1, addresses[payer])[0]
        until(lambda: observer.rpc("getbestblockhash") == tip, "peer block synchronization")
        records = json.loads(wallet("read", "--datadir", observer.data, "--rpcport", observer.port,
                                    "--txid", txid, "--block", tip))
        expected = ({"kind":"file", "media_type":"application/octet-stream", "hex":file.read_bytes().hex()}
                    if payer == 87 else {"kind":"message", "text":message})
        check(records == [dict(vout=1, **expected)], "incorrect mined record")
    for length in (1,70,71,75):
        script = record_script("message", b"x"*length)
        check(read_record(script) == ("message", b"", b"x"*length), "record boundary mismatch")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--daemon", required=True, type=Path)
    p.add_argument("--openssl", default="openssl")
    p.add_argument("--onion", help="test fixture v3 service mapping virtual port 28444 to the origin P2P port")
    p.add_argument("--origin-p2p-port", type=int, default=39544)
    p.add_argument("--socks-port", type=int, default=9050)
    args = p.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="maza-profile-test-") as tmp:
        lab = Path(tmp)
        check_vectors(args.openssl, lab)
        check_private_files(lab)
        for d in ("origin", "observer", "restored"):
            (lab/d).mkdir()
        opts = ["-pqtor", f"-pqsocksport={args.socks_port}"] if args.onion else []
        binary = str(args.daemon.resolve(strict=True))
        origin = PrivateNode(binary, lab/"origin", opts+[f"-port={args.origin_p2p_port}"] if opts else [])
        observer = origin
        for extra in (["-pqtor", "-bind=0.0.0.0"], ["-pqtor", "-pqpeer=example.com"],
                      ["-pqtor", "-pqpeer="+"a"*56+".onion"], ["-pqtor", "-pqsocksport=65536"]):
            refusal = subprocess.run([binary, "-pqregtest", "-datadir="+str(origin.data), *extra],
                                     capture_output=True, timeout=6)
            check(refusal.returncode != 0, "unsafe experimental network configuration accepted")
        origin.start()
        try:
            if args.onion:
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1", 0))
                    port = sock.getsockname()[1]
                observer = PrivateNode(binary, lab/"observer", opts+[f"-port={port}", f"-pqpeer={args.onion}"])
                observer.start()
                until(lambda: any(peer.get("addr") == args.onion and peer.get("version", 0) > 0
                                  for peer in observer.rpc("getpeerinfo")), "Tor v3 P2P handshake", timeout=180)
                # Even an explicit local addnode request must not escape the onion allowlist.
                with socket.socket() as direct:
                    direct.bind(("127.0.0.1", 0))
                    direct.listen(1)
                    direct.settimeout(1)
                    observer.rpc("addnode", f"127.0.0.1:{direct.getsockname()[1]}", "onetry")
                    try:
                        client, _ = direct.accept()
                    except socket.timeout:
                        pass
                    else:
                        client.close()
                        raise RuntimeError("Direct connection escaped Tor restriction")
            exercise(args, lab, origin, observer)
        finally:
            if observer is not origin and hasattr(observer, "process"):
                observer.stop()
            origin.stop()
    print("PASS: all three wallet CLI profiles, backup/restore, messages and embedded bytes" +
          (" replicated over a Tor v3 onion service." if args.onion else " on an offline node."))


if __name__ == "__main__":
    main()
