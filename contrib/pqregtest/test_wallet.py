#!/usr/bin/env python3
"""Exercise the public wallet commands against disposable native research nodes."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
from contextlib import closing
import subprocess
import sys
import tempfile
import time

from demo import PrivateNode, check
from protocol import (COIN, GENESIS, SingleInputSpend, address, destination, h, h2,
                      receiving_program, record_script, read_record, signature_context, spki_prefix)
from rpc import RpcError, private_bytes, research_cookie
from sealed import DOMAIN, open_message
from pinball_inbox import GRANT_TABLE, read_for_member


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
    chain = data / "zapcpu"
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
                   "--age", args.age, "--passphrase-stdin", *map(str, argv)]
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
    for invalid in (encode("zapcpu", 2, program), address(bytes([65])+h(b"x")), address(bytes([99])+h(b"x"))):
        check(not origin.rpc("validateaddress", invalid)["isvalid"], "invalid receiving address accepted")
    file = lab / "note.bin"
    file.write_bytes(bytes(range(32)))
    message = "MAZA science 🧪"
    for payer, recipient in ((44, 65), (65, 87), (87, 44)):
        mined = origin.mine_fixture(101, addresses[payer], observer)
        block = mined[0]
        if payer == 44:
            check_exact_payment(wallet, origin, observer, keys[payer], addresses[payer], addresses[recipient], mined[1])
        funding = origin.rpc("getblock", block, 2)["tx"][0]
        args_spend = ["spend", "--datadir", origin.data, "--rpcport", origin.port, "--txid", funding["txid"],
                      "--vout", 0, "--to", addresses[recipient], "--fee-payus", 50000]
        wallet(*args_spend, "--key", keys[recipient], fail=True)
        if payer == 44:
            wallet(*args_spend, "--key", keys[payer], "--message", "x"*4097, fail=True)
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
        tip = origin.mine_fixture(1, addresses[payer], observer)[0]
        until(lambda: observer.rpc("getbestblockhash") == tip, "peer block synchronization")
        records = json.loads(wallet("read", "--datadir", observer.data, "--rpcport", observer.port,
                                    "--txid", txid, "--block", tip))
        expected = ({"kind":"file", "media_type":"application/octet-stream", "hex":file.read_bytes().hex()}
                    if payer == 87 else {"kind":"message", "text":message})
        check(records == [dict(vout=1, **expected)], "incorrect mined record")
    for length in (1,70,71,75):
        script = record_script("message", b"x"*length)
        check(read_record(script) == ("message", b"", b"x"*length), "record boundary mismatch")

    check_large_records(args, lab, wallet, origin, observer, keys[65], addresses[65], addresses[87])


def check_exact_payment(wallet, node, observer, key, seller, buyer, block):
    funding = node.rpc("getblock", block, 2)["tx"][0]
    value = int(funding["vout"][0]["value"] * COIN)
    fee = 50000
    command = ["spend", "--key", key, "--datadir", node.data, "--rpcport", node.port,
               "--txid", funding["txid"], "--vout", 0, "--to", buyer, "--fee-payus", fee]
    for amount in (-1, 0, value - fee + 1):
        wallet(*command, "--amount-payus", amount, fail=True)
    wallet(*command, "--amount-payus", COIN, "--message", "note", fail=True)
    whole = wallet(*command, "--amount-payus", value - fee)
    check(len(node.rpc("decoderawtransaction", whole)["vout"]) == 1, "zero change produced an output")
    small = node.rpc("decoderawtransaction", wallet(*command, "--amount-payus", value - fee - 1))
    check(small["vout"][1]["value"] * COIN == 1, "one payu of change was lost to the fee")
    raw = wallet(*command, "--amount-payus", COIN)
    payment = node.rpc("decoderawtransaction", raw)
    outputs = [(out["value"] * COIN, out["scriptPubKey"]["hex"]) for out in payment["vout"]]
    check(outputs == [(COIN, destination(buyer).hex()), (value - COIN - fee, destination(seller).hex())],
          "incorrect exact payment, change or fee")
    check(payment["txid"] not in node.rpc("getrawmempool"), "preparing an exact payment submitted it")
    check(node.rpc("sendrawtransaction", raw) == payment["txid"], "reviewed exact payment was not accepted")
    check(node.rpc("sendrawtransaction", raw) == payment["txid"], "retry did not return the same transaction")
    tip = node.mine_fixture(1, seller, observer)[0]
    until(lambda: observer.rpc("getbestblockhash") == tip, "exact payment block synchronization")
    for index, (amount, script) in enumerate(outputs):
        out = observer.rpc("gettxout", payment["txid"], index)
        check(out["value"] * COIN == amount and out["scriptPubKey"]["hex"] == script
              and out["confirmations"] == 1, "confirmed payment or change differs")


def check_large_records(args, lab, wallet, origin, observer, signing_key, payer, recipient):
    # The sender needs only the public recipient. The observer gets the private key in a later step.
    def identity(name, *options):
        key = lab / name
        subprocess.run([args.age_keygen, *options, "-o", key], check=True, capture_output=True)
        public = lab / (name + ".pub")
        public.write_bytes(subprocess.check_output([args.age_keygen, "-y", key]))
        return key, public

    inbox, public = identity("inbox")
    other, other_public = identity("other-inbox")
    _, classic = identity("classic", "-pq=false")
    plaintext = lab / "private.txt"
    secret_text = "pinball inbox fixture\n".ljust(4096, "x")
    plaintext.write_text(secret_text)
    ciphertext = lab / "message.age"
    def prepare(public_key, dest, **kwargs):
        return wallet("seal", "--recipient-file", public_key, "--input", plaintext, "--output", dest, **kwargs)

    prepare(classic, ciphertext, fail=True)
    check(not ciphertext.exists(), "legacy recipient wrote an envelope")
    record_id = prepare(public, ciphertext)
    envelope = ciphertext.read_bytes()
    prepare(public, ciphertext, fail=True)
    check(ciphertext.read_bytes() == envelope, "seal replaced an existing envelope")
    check(prepare(public, lab / "second.age") != record_id, "repeated encryption revealed equality")
    # Authentication failure must release no bytes to the caller.
    for content, key in ((envelope[:-1] + bytes([envelope[-1] ^ 1]), inbox), (envelope, other)):
        try:
            open_message(args.age, key, content)
        except ValueError:
            pass
        else:
            raise RuntimeError("wrong identity or altered ciphertext opened")
    multi = subprocess.check_output([args.age, "-r", public.read_text().strip(),
                                     "-r", other_public.read_text().strip()], input=DOMAIN + b"fixture")
    try:
        open_message(args.age, inbox, multi)
    except ValueError:
        pass
    else:
        raise RuntimeError("multiple-recipient envelope opened")
    inbox.chmod(0o644)
    try:
        open_message(args.age, inbox, envelope)
    except ValueError:
        pass
    else:
        raise RuntimeError("group-readable private identity accepted")
    finally:
        inbox.chmod(0o600)
    for raw in (b"another application", DOMAIN + b" "):
        unrelated = subprocess.check_output([args.age, "-r", public.read_text().strip()], input=raw)
        try:
            open_message(args.age, inbox, unrelated)
        except ValueError:
            pass
        else:
            raise RuntimeError("foreign or blank authenticated content opened")

    file = lab / "large.bin"
    file.write_bytes(bytes(range(256)) * 16)
    for sealed in (False, True):
        block = origin.mine_fixture(101, payer, observer)[0]
        prev = origin.rpc("getblock", block, 2)["tx"][0]["txid"]
        pay = ["spend", "--key", signing_key, "--datadir", origin.data, "--rpcport", origin.port,
               "--txid", prev, "--vout", 0, "--to", recipient, "--fee-payus", 50000]
        pay += ["--sealed", ciphertext] if sealed else ["--inscribe", file]
        signed = wallet(*pay)
        decoded = origin.rpc("decoderawtransaction", signed)
        check(len(decoded["vout"]) == 2, "expected a single transaction and one data output")
        script = bytes.fromhex(decoded["vout"][1]["scriptPubKey"]["hex"])
        if sealed:
            check(secret_text[:20].encode() not in bytes.fromhex(signed), "plaintext appeared in transaction")
            check(h(script).hex() == record_id, "wallet did not sign the prepared envelope")
        txid = wallet(*pay, "--submit")
        check(txid == decoded["txid"], "reviewed outputs changed on submit")
        until(lambda: txid in observer.rpc("getrawmempool"), "record transaction relay before mining")
        locate = ["--datadir", observer.data, "--rpcport", observer.port, "--txid", txid]
        if sealed:
            wallet("open", *locate, "--identity", inbox, fail=True)
        tip = origin.mine_fixture(1, payer, observer)[0]
        until(lambda: observer.rpc("getbestblockhash") == tip, "confirmed record replication")
        rows = json.loads(wallet("read", *locate, "--block", tip))
        if sealed:
            check(rows == [dict(vout=1, kind="sealed", record_id=record_id, bytes=len(envelope))],
                  "unexpected public record metadata")
            open_args = ["open", *locate, "--block", tip]
            wallet(*open_args, "--identity", other, fail=True)
            wallet(*open_args, "--identity", inbox, "--record-id", "00"*32, fail=True)
            wallet(*open_args, "--identity", inbox, "--vout", 0, fail=True)
            # The test nodes have txindex. The transaction hash alone locates the message.
            result = json.loads(wallet("open", *locate, "--identity", inbox, "--record-id", record_id))
            check(result == dict(txid=txid, vout=1, record_id=record_id, text=secret_text),
                  "incorrect decrypted message")
            with closing(sqlite3.connect(lab / "grants.sqlite")) as db:
                db.execute(GRANT_TABLE)
                db.execute("INSERT INTO inbox_grants VALUES (?,?,?,?)", (1, txid, 1, record_id))
                db.commit()
                check(read_for_member(db, 1, txid, observer, inbox, age=args.age) == result, "granted read")
                for member, index in ((2, 1), (1, 0), (None, 1)):
                    try:
                        read_for_member(db, member, txid, None, None, vout=index, age=args.age)
                    except PermissionError:
                        pass
                    else:
                        raise RuntimeError("database grant check failed")
                db.execute("DELETE FROM inbox_grants")
                try:
                    read_for_member(db, 1, txid, None, None)
                except PermissionError:
                    pass
                else:
                    raise RuntimeError("revoked grant still allowed a read")
            origin.rpc("invalidateblock", tip)
            wallet("open", "--datadir", origin.data, "--rpcport", origin.port, "--txid", txid,
                   "--block", tip, "--identity", inbox, fail=True)
        else:
            check(rows == [dict(vout=1, kind="file", media_type="application/octet-stream",
                                hex=file.read_bytes().hex())], "4096-byte inscription differed")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--daemon", required=True, type=Path)
    p.add_argument("--openssl", default="openssl")
    p.add_argument("--age", default="age")
    p.add_argument("--age-keygen", default="age-keygen")
    p.add_argument("--onion", help="test fixture v3 service mapping virtual port 31444 to the origin P2P port")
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
            refusal = subprocess.run([binary, "-zapcpu", "-datadir="+str(origin.data), *extra],
                                     capture_output=True, timeout=6)
            check(refusal.returncode != 0, "unsafe experimental network configuration accepted")
        origin.args.append("-txindex=1")
        origin.start()
        try:
            if args.onion:
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1", 0))
                    port = sock.getsockname()[1]
                observer = PrivateNode(binary, lab/"observer", opts+[f"-port={port}", f"-pqpeer={args.onion}"])
                observer.args.append("-txindex=1")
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
    print("PASS: all three wallet CLI profiles, backup/restore, 4 KiB public and encrypted records, mempool relay and confirmed inbox lookup" +
          (" replicated over a Tor v3 onion service." if args.onion else " on an offline node."))


if __name__ == "__main__":
    main()
