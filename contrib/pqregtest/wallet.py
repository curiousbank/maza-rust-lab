#!/usr/bin/env python3
"""MAZA research wallet. Choose a signature profile, receive test coins and sign a payment."""
import argparse
import getpass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from protocol import (COIN, MAX_CONTENT, MAX_ENVELOPE, KEY_BYTES, SIGNATURE_BYTES, SingleInputSpend, address, destination,
                      h, pb_address, receiving_program, record_script, read_record, signature_context, spki_prefix)
from handoff import ASSET_CARRIER_MIN, verify_handoff
from rpc import LocalRPC, RpcError, private_bytes
from sealed import confirmed_message, read_file, seal, single_recipient


def openssl(executable, args, password, data=None):
    # An inherited pipe keeps the passphrase out of arguments, files and the environment.
    read_end, write_end = os.pipe()
    try:
        with os.fdopen(write_end, "wb") as stream:
            stream.write(password + b"\n")
        command = [executable, *[f"fd:{read_end}" if x == "{passfd}" else x for x in args]]
        result = subprocess.run(command, input=data or b"", capture_output=True, pass_fds=(read_end,), timeout=30)
        if result.returncode:
            raise ValueError("OpenSSL operation failed. Check the key, passphrase and OpenSSL 3.5+ provider.")
        return result.stdout
    finally:
        os.close(read_end)


def new_key(exe, path, level, password):
    if path.exists():
        raise ValueError("Key file already exists")
    # Convert in memory; only the encrypted PKCS#8 bytes reach disk.
    plain = subprocess.run([exe, "genpkey", "-algorithm", f"ML-DSA-{level}"], stdin=subprocess.DEVNULL,
                           capture_output=True, check=True, timeout=30).stdout
    encrypted = openssl(exe, ["pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256",
                              "-iter", "600000", "-passout", "{passfd}"], password, plain)
    # Publish a complete file atomically without replacing another key.
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(encrypted)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)


def public_identity(exe, encrypted, password):
    if not encrypted.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n"):
        raise ValueError("Expected an encrypted PKCS#8 research key")
    der = openssl(exe, ["pkey", "-passin", "{passfd}", "-pubout", "-outform", "DER"], password, encrypted)
    for level, size in KEY_BYTES.items():
        prefix = spki_prefix(level)
        if len(der) == len(prefix)+size and der.startswith(prefix):
            pub = der[len(prefix):]
            return level, pub, address(receiving_program(level, pub))
    raise ValueError("Unsupported public key encoding")


def passphrase(args):
    if args.passphrase_stdin:
        password = sys.stdin.buffer.readline(1025).removesuffix(b"\n")
    else:
        if not sys.stdin.isatty():
            raise ValueError("Use a terminal, or supply the passphrase through a private stdin pipe")
        password = getpass.getpass("Key passphrase: ").encode()
        if args.cmd == "new" and password != getpass.getpass("Repeat passphrase: ").encode():
            raise ValueError("Passphrases differ")
    if not 1 <= len(password) <= 512 or any(c in password for c in (b"\x00", b"\n", b"\r")):
        raise ValueError("Use a nonempty passphrase of at most 512 bytes on one line")
    if args.cmd == "new" and len(password) < 12:
        raise ValueError("Use a passphrase of at least 12 bytes for this new key")
    return password


def hex_digest(value):
    if not re.fullmatch("[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("expected exactly 64 hexadecimal digits")
    return value.lower()


def spend_output(args, node, encrypted, password, level, pub, sender):
    if args.vout < 0 or args.fee_payus <= 0:
        raise ValueError("Provide a nonnegative output index and a positive fee in payus")
    output = node.rpc("gettxout", args.txid, args.vout)
    if not output or output["scriptPubKey"]["hex"] != destination(sender).hex():
        raise ValueError("Selected unspent output must belong to this research key")
    if output.get("coinbase") and output["confirmations"] < 100:
        raise ValueError("Coinbase output is still maturing")
    payus = output["value"] * COIN
    value = int(payus)
    if value != payus:
        raise ValueError("Selected output contains a fractional payu")
    if args.fee_payus >= value:
        raise ValueError("Fee must be smaller than the selected output")
    signal_digest = args.pinball_signal
    if args.asset_handoff is not None:
        if output["confirmations"] < 1:
            raise ValueError("An asset handoff requires a confirmed carrier")
        if value - args.fee_payus < ASSET_CARRIER_MIN:
            raise ValueError("The recipient carrier must keep at least 1,000 payus after the fee")
        signal_digest = args.asset_handoff
    record = None
    if signal_digest is not None:
        record = record_script("pinball-signal", bytes.fromhex(signal_digest))
    elif args.message is not None:
        record = record_script("message", args.message.encode())
    elif args.inscribe:
        record = record_script("file", read_file(args.inscribe, MAX_CONTENT), args.media_type.encode("ascii"))
    elif args.sealed:
        record = single_recipient(read_file(args.sealed, MAX_ENVELOPE - 5))
    available = value - args.fee_payus
    amount = available if args.amount_payus is None else args.amount_payus
    if not 1 <= amount <= available:
        raise ValueError("Payment must fit the selected output after its explicit fee")
    if args.amount_payus is not None and output["confirmations"] < 1:
        raise ValueError("An exact payment requires a confirmed input")
    source_script = destination(sender)
    change = (available - amount, source_script) if amount < available else None
    spend = SingleInputSpend(args.txid, amount, destination(args.to), vout=args.vout, record=record, change=change)
    digest = spend.digest(source_script, value)
    # OpenSSL's one-shot ML-DSA signer needs a seekable digest input.
    with tempfile.NamedTemporaryFile() as message:
        message.write(digest)
        message.flush()
        signature = openssl(args.openssl, ["pkeyutl", "-sign", "-rawin", "-in", message.name,
                                          "-inkey", "/dev/stdin", "-passin", "{passfd}",
                                          "-pkeyopt", "context-string:" + signature_context(level)], password, encrypted)
    if len(signature) != SIGNATURE_BYTES[level]:
        raise ValueError("Unexpected signature size")
    raw = spend.encode([signature, pub]).hex()
    return node.rpc("sendrawtransaction", raw) if args.submit else raw


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--openssl", default="openssl")
    p.add_argument("--passphrase-stdin", action="store_true", help="read from a private pipe instead of prompting")
    p.add_argument("--age", default="age", help="path to a trusted age 1.4+ executable")
    sub = p.add_subparsers(dest="cmd", required=True)
    check = sub.add_parser("check-maza", allow_abbrev=False,
                           help="look up inherited outputs from a MAZA backup on a local ZAP node (read only)")
    check.add_argument("--wallet-copy", required=True, type=Path, help="private offline backup, never the live wallet.dat")
    check.add_argument("--datadir", required=True, type=Path, help="parent of the local zap/ node directory")
    check.add_argument("--rpcport", required=True, type=int)
    check.add_argument("--funding-tx", type=hex_digest, action="append", default=[],
                       help="check only these original transaction IDs instead of the backup's history")
    check.add_argument("--receipt", type=hex_digest, help="check which matching outputs a confirmed ZAP transaction spent")
    check.add_argument("--details", action="store_true", help="include the original outpoints in this private report")
    new = sub.add_parser("new", help="create an encrypted key and print its receiving address")
    new.add_argument("--level", type=int, choices=KEY_BYTES, help="signature profile; default 65")
    receive = sub.add_parser("receive", help="derive the receiving address from an existing or restored key")
    for command in (new, receive):
        command.add_argument("--format", choices=("standard", "pb"),
                             help="profile 65 shows PB in a terminal and standard spelling in a pipe by default")
    pay = sub.add_parser("spend", help="send one entire output minus an explicit fee; prints signed hex unless --submit")
    read = sub.add_parser("read", help="read public messages and inscriptions by transaction ID")
    handoff = sub.add_parser("verify-handoff", help="check a confirmed transfer from a known Pinball carrier")
    handoff.add_argument("--block", type=hex_digest, required=True)
    handoff.add_argument("--previous-block", type=hex_digest, required=True)
    handoff.add_argument("--previous-txid", type=hex_digest, required=True)
    handoff.add_argument("--previous-vout", type=int, required=True)
    handoff.add_argument("--previous-owner", required=True, help="registered ZAP carrier address")
    handoff.add_argument("--to", required=True, help="approved recipient ZAP carrier address")
    handoff.add_argument("--envelope-sha256", type=hex_digest, required=True)
    handoff.add_argument("--confirmations", type=int, default=6, help="required active-chain depth (default 6)")
    prepare = sub.add_parser("seal", help="encrypt a message to Pinball before signing any payment")
    prepare.add_argument("--asset-instruction", action="store_true",
                         help="validate PB-ASSET/1 registration or transfer JSON before encryption")
    prepare.add_argument("--recipient-file", type=Path, required=True)
    prepare.add_argument("--input", type=Path, required=True, help="UTF-8 message file")
    prepare.add_argument("--output", type=Path, required=True, help="new file for reusable ciphertext")
    decrypt = sub.add_parser("open", help="open a confirmed sealed message by transaction ID")
    decrypt.add_argument("--identity", required=True, type=Path, help="private inbox identity file")
    decrypt.add_argument("--vout", default=1, type=int)
    decrypt.add_argument("--record-id", type=hex_digest, help="optional expected SHA-256 of the output script")
    for cmd in (new, receive, pay):
        cmd.add_argument("--key", required=True, type=Path)
    for cmd in (pay, read, decrypt, handoff):
        cmd.add_argument("--datadir", required=True, type=Path, help="explicit parent of the local zapcpu directory")
        cmd.add_argument("--rpcport", type=int, default=31443)
        cmd.add_argument("--txid", required=True, type=hex_digest)
    for cmd in (read, decrypt):
        cmd.add_argument("--block", type=hex_digest, help="containing block hash for nodes without a transaction index")
    pay.add_argument("--vout", type=int, required=True)
    pay.add_argument("--to", required=True)
    pay.add_argument("--fee-payus", required=True, type=int)
    payload = pay.add_mutually_exclusive_group()
    payload.add_argument("--amount-payus", type=int, help="send this exact coin amount and return any change to the source key")
    payload.add_argument("--asset-handoff", type=hex_digest, metavar="SHA256",
                         help="transfer one confirmed PQ carrier and preserve the 1,000-payu minimum after fees")
    payload.add_argument("--pinball-signal", type=hex_digest, metavar="SHA256",
                         help="commit to the SHA-256 of a Pinball Signal’s exact encrypted envelope bytes")
    payload.add_argument("--message", help="public UTF-8 text, up to 4096 bytes")
    payload.add_argument("--inscribe", metavar="FILE", type=Path, help="embed up to 4096 file bytes verbatim")
    payload.add_argument("--sealed", type=Path, help="embed a previously sealed inbox envelope")
    pay.add_argument("--media-type", default="application/octet-stream")
    pay.add_argument("--submit", action="store_true", help="broadcast to the verified local research chain")
    args = p.parse_args()
    if args.cmd == "check-maza":
        if args.passphrase_stdin:
            p.error("The read-only check never takes a passphrase")
        from fork_check import check_backup
        print(json.dumps(check_backup(args), indent=2))
        return
    if args.cmd == "seal":
        print(seal(args.age, args.recipient_file, args.input, args.output, asset_instruction=args.asset_instruction))
        return
    if args.cmd in ("read", "open", "spend", "verify-handoff"):
        node = LocalRPC(args.datadir, args.rpcport)
        node.verify_chain()
    if args.cmd == "verify-handoff":
        receipt = verify_handoff(node, txid=args.txid, block=args.block, previous_txid=args.previous_txid,
                                 previous_block=args.previous_block, previous_owner=args.previous_owner,
                                 previous_vout=args.previous_vout, to=args.to, envelope_sha256=args.envelope_sha256,
                                 confirmations=args.confirmations)
        print(json.dumps(receipt))
        return
    if args.cmd in ("read", "open"):
        params = [args.txid, True] + ([args.block] if args.block else [])
        tx = node.rpc("getrawtransaction", *params)
        if args.cmd == "open":
            print(json.dumps(confirmed_message(tx, args.txid, args.vout, args.record_id, args.identity, args.age)))
            return
        result = []
        for out in tx["vout"]:
            try:
                script = bytes.fromhex(out["scriptPubKey"]["hex"])
                record = read_record(script)
            except ValueError:
                result.append({"vout": out["n"], "kind": "invalid"})
                continue
            if record:
                kind, media, content = record
                item = {"vout": out["n"], "kind": kind}
                if kind == "message":
                    item["text"] = content.decode()
                elif kind == "pinball-signal":
                    item["envelope_sha256"] = content.hex()
                elif kind == "sealed":
                    item.update(record_id=h(script).hex(), bytes=len(content))
                else:
                    item.update(media_type=media.decode(), hex=content.hex())
                result.append(item)
        print(json.dumps(result, ensure_ascii=True))
        return
    if args.cmd == "new" and args.level is None:
        if sys.stdin.isatty() and not args.passphrase_stdin:
            print("Signing profile: 44 compact | 65 balanced | 87 highest ML-DSA category", file=sys.stderr)
            print("Profile [65]: ", file=sys.stderr, end="", flush=True)
            args.level = int(sys.stdin.readline().strip() or "65")
        else:
            args.level = 65
    password = passphrase(args)
    if args.cmd == "new":
        if args.level not in KEY_BYTES:
            raise ValueError("Choose profile 44, 65 or 87")
        if args.format == "pb" and args.level != 65:
            raise ValueError("Choose profile 65 for the compact PB address")
        new_key(args.openssl, args.key, args.level, password)
    encrypted = private_bytes(args.key, 16384)
    level, pub, addr = public_identity(args.openssl, encrypted, password)
    if args.cmd == "spend":
        print(spend_output(args, node, encrypted, password, level, pub, addr))
    elif args.format == "pb" or (args.format is None and level == 65 and sys.stdout.isatty()):
        print(pb_address(receiving_program(level, pub)))
    else:
        print(addr)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RpcError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
