"""Compare the Rust reader with the Python wallet on fixed and boundary inputs."""
import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "contrib/pqregtest"))
from protocol import read_record, record_script


def main(binary):
    vectors = json.loads((ROOT / "contrib/pqregtest/vectors.json").read_text())
    scripts = [case["record_script_hex"] for case in vectors["vectors"]]
    scripts += [record_script("message", b"q" * n).hex() for n in (1, 70, 71, 75, 76, 250, 251, 4096)]
    scripts += [record_script("message", "snow ☃\n".encode()).hex(),
                record_script("file", b"\x00\xff", b"application/x-test+v1").hex(),
                record_script("file", b"", b"a/b").hex(),
                record_script("file", bytes(range(256)) * 16, b"application/octet-stream").hex(),
                record_script("sealed", b"age-encryption.org/v1\n-> mlkem768x25519 " + bytes(2048)).hex()]
    digest = bytes(range(32))
    signal = record_script("pinball-signal", digest)
    expected = b"\x6a\x24PBS1" + digest
    if signal != expected or read_record(expected) != ("pinball-signal", b"", digest):
        raise ValueError("PBS1 differs from the Pinball Signal wire format")
    scripts += [signal.hex(), signal[:-1].hex(), (signal + b"x").hex(),
                (b"\x6a\x4c\x24" + signal[2:]).hex(), (b"\x6a\x23" + signal[2:-1]).hex(),
                signal.replace(b"PBS1", b"PBS2").hex()]
    v2 = record_script("message", b"x" * 251)
    scripts += [(v2[:7] + b"\x01" + v2[8:]).hex(), (v2 + b"x").hex(),
                (v2[:2] + b"\x00\x00" + v2[4:]).hex(), "6a0750425102016869"]
    scripts += ["6a" + x for x in ("055042510101", "0650425101011c", "065042510101ff",
                                   "06504251010120", "4c06504251010161", "07504251010161",
                                   "08504251010209612f", "09504251010203412f62", "055042510109")]
    scripts += ["", "zz", "f", "00" * 84, "é3"]
    for script in scripts:
        try:
            value = read_record(bytes.fromhex(script))
        except ValueError:
            value = None
        result = subprocess.run([binary, script], capture_output=True, text=True, timeout=5)
        if value is None:
            if result.returncode == 0 or result.stdout:
                raise ValueError(f"unexpected acceptance: {script!r}")
        else:
            kind, mime, content = value
            fields = [kind, mime.decode(), content.hex()] if kind == "file" else [kind, content.hex()]
            if result.returncode or result.stdout != "\t".join(fields) + "\n":
                raise ValueError(f"reader disagreement: {script!r}")
    for digest in (bytes(32), bytes([255])*32, bytes(range(32)), hashlib.sha256(b"fixture").digest()):
        marker = record_script("pinball-signal", digest).hex()
        expected = "b" + base64.b32encode(bytes.fromhex("01551220") + digest).decode().lower().rstrip("=")
        out = subprocess.check_output([binary, "cid", marker], text=True, timeout=5)
        if out != expected + "\n":
            raise ValueError("raw CIDv1 differs from the independent base32 encoding")
    for args in (["cid"], ["cid", v2.hex()], ["cid", signal[:-1].hex()], ["cid", signal.hex(), "extra"]):
        out = subprocess.run([binary, *args], capture_output=True, timeout=5)
        if out.returncode == 0 or out.stdout:
            raise ValueError("unexpected CID for invalid input")
    print(f"PASS: {len(scripts)} record cases, all three signed wallet fixtures and eight CID cases")


if __name__ == "__main__":
    main(sys.argv[1])
