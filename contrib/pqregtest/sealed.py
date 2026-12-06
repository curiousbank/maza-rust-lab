"""Pinball's research inbox. age performs all encryption and decryption."""
import os
import re
import stat
import subprocess
import tempfile

from asset_instruction import parse_instruction
from protocol import GENESIS, MAX_CONTENT, h, read_record, record_script
from rpc import private_bytes

DOMAIN = b"Pinball/MAZA/inbox/v1\x00" + bytes.fromhex(GENESIS) + b"\x00"


def read_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected a regular file")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"File exceeds {limit} bytes")
        return data


def validate_message(data):
    if len(data) > MAX_CONTENT or not data.decode("utf-8").strip():
        raise ValueError("Expected 1 to 4096 bytes of nonblank UTF-8 text")


def run_age(executable, args, data, pass_fds=()):
    result = subprocess.run([executable, *args], input=data, capture_output=True,
                            pass_fds=pass_fds, timeout=30)
    if result.returncode:
        raise ValueError("age could not authenticate the message or use the selected key")
    return result.stdout


def single_recipient(envelope):
    header, separator, _ = envelope.partition(b"\n--- ")
    if not separator or header.count(b"\n-> ") != 1:
        raise ValueError("Expected one native post-quantum recipient")
    return record_script("sealed", envelope)


def seal(executable, recipient_file, source, output, *, asset_instruction=False):
    recipient = read_file(recipient_file, 4096).strip()
    if not re.fullmatch(rb"age1pq1[023456789acdefghjklmnpqrstuvwxyz]+", recipient):
        raise ValueError("Expected one native age post-quantum public recipient")
    plain = read_file(source, MAX_CONTENT)
    validate_message(plain)
    if asset_instruction:
        parse_instruction(plain.decode("utf-8"))
    envelope = run_age(executable, ["-r", recipient.decode("ascii")], DOMAIN + plain)
    script = single_recipient(envelope)
    # Write the ciphertext once so review, signing, retries and lookup use the same bytes.
    with tempfile.NamedTemporaryFile(dir=output.parent) as tmp:
        tmp.write(envelope)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, output)
        parent = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    return h(script).hex()


def open_message(executable, identity, envelope):
    single_recipient(envelope)
    entries = [line for line in private_bytes(identity, 8192).splitlines()
               if line and not line.startswith(b"#")]
    if len(entries) != 1 or not re.fullmatch(rb"AGE-SECRET-KEY-PQ-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}", entries[0]):
        raise ValueError("Expected one private native age post-quantum identity")
    reader, writer = os.pipe()
    try:
        with os.fdopen(writer, "wb") as pipe:
            pipe.write(entries[0] + b"\n")
        plaintext = run_age(executable, ["-d", "-i", f"/dev/fd/{reader}"], envelope, (reader,))
    finally:
        os.close(reader)
    if not plaintext.startswith(DOMAIN):
        raise ValueError("Authenticated payload belongs to another protocol or chain")
    message = plaintext[len(DOMAIN):]
    validate_message(message)
    return message.decode("utf-8")


def confirmed_message(tx, txid, vout, expected_id, identity, executable, *, with_commitment=False):
    if tx["txid"] != txid or tx.get("confirmations", 0) < 1 or tx.get("in_active_chain") is False:
        raise ValueError("Expected a transaction confirmed on the active research chain")
    if not 0 <= vout < len(tx["vout"]):
        raise ValueError("Output index outside transaction")
    out = tx["vout"][vout]
    script = bytes.fromhex(out["scriptPubKey"]["hex"])
    record = read_record(script)
    if out["n"] != vout or out["value"] != 0 or not record or record[0] != "sealed":
        raise ValueError("Expected a zero-value sealed output")
    record_id = h(script).hex()
    if expected_id is not None and expected_id != record_id:
        raise ValueError("Unexpected record hash")
    message = open_message(executable, identity, record[2])
    result = dict(txid=txid, vout=vout, record_id=record_id, text=message)
    if with_commitment:
        result.update(envelope_sha256=h(record[2]).hex(), block=tx["blockhash"])
    return result
