"""Compare the Rust wire fields and test signatures on disposable keys. Requires OpenSSL 3.5+."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from parent_archive import GENESIS
from protocol import SingleInputSpend, ZAP_TX_VERSION, h, h2, u32


PIN = bytes.fromhex("00000000000000f35417a67ff0bb5cec6a1c64d13bb1359ae4a03d2c9d44d900")[::-1]


def lab_id(salt):
    return h(b"QuantumPinball/ZAP/chain-id/v1\0" + GENESIS + u32(91800) + PIN + salt)


def fields(tool, dest, base, ref=()):
    text = subprocess.check_output([tool, "encode", dest.hex(), base.hex(), *ref], text=True)
    ext, message = (bytes.fromhex(line) for line in text.splitlines())
    return ext, h2(message)


def sample_spend(chain_id=None):
    # Synthetic outpoint and destination used only as a byte-encoding fixture.
    return SingleInputSpend("11" * 32, 700, b"\x51", chain_id=chain_id)


def wire_examples(tool):
    spend = sample_spend()
    dest = lab_id(h(b"private fixture A"))
    ref = (bytes(range(32)).hex(), bytes(range(32, 64)).hex(), "7")
    ext, digest = fields(tool, dest, sample_spend(dest).base_digest(b"\x51", 810), ref)
    legacy = spend.encode()
    witness = spend.encode([b"\x01"])
    # Insert mandatory base fields before nLockTime, after any input witnesses.
    return {
        "scope": "synthetic encoding fixture only",
        "destination_chain_id": dest.hex(),
        "source_maza_block": ref[0], "source_maza_txid": ref[1], "source_vout": 7,
        "extension": ext.hex(), "spend_digest": digest.hex(),
        "parent_legacy": legacy.hex(), "parent_witness": witness.hex(),
        "child_base": (u32(ZAP_TX_VERSION) + b"\x00\x02" + legacy[4:-4] + ext + legacy[-4:]).hex(),
        "child_witness": (u32(ZAP_TX_VERSION) + b"\x00\x03" + witness[6:-4] + ext + witness[-4:]).hex(),
    }


def check(tool, openssl):
    dest = lab_id(h(b"private fixture A"))
    alt = lab_id(h(b"private fixture B"))
    base = sample_spend(dest).base_digest(b"\x51", 810)
    block, txid = bytes(range(32)), bytes(range(32, 64))
    ref = (block.hex(), txid.hex(), "7")
    ext, signed = fields(tool, dest, base, ref)
    expected = b"\x01" + dest + b"\x01" + block[::-1] + txid[::-1] + u32(7)
    assert ext == expected
    assert signed == h2(b"QuantumPinball/ZAP/spend/v1\0" + expected + base)
    plain, plain_digest = fields(tool, dest, base)
    assert plain == b"\x01" + dest + b"\x00"
    def accepts(chain, data):
        run = subprocess.run([tool, "check", chain.hex(), data.hex()], capture_output=True)
        return run.returncode == 0
    assert accepts(dest, ext) and accepts(dest, plain)
    for value in (ext[:-1], ext + b"\0", bytes([2]) + ext[1:], ext[:33] + b"\x02" + ext[34:]):
        assert not accepts(dest, value)
    assert not accepts(alt, ext)
    variations = [sample_spend().digest(b"\x51", 810), base, plain_digest, fields(tool, alt, base, ref)[1],
                  fields(tool, dest, base, (txid.hex(), txid.hex(), "7"))[1],
                  fields(tool, dest, base, (block.hex(), block.hex(), "7"))[1],
                  fields(tool, dest, base, (block.hex(), txid.hex(), "8"))[1],
                  fields(tool, dest, bytes(32), ref)[1]]
    for name, key_options, sig_options in [
            ("secp256k1", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp256k1"],
             ["-pkeyopt", "digest:sha256"]),
            ("ML-DSA-65", ["-algorithm", "ML-DSA-65"],
             ["-rawin", "-pkeyopt", "context-string:QuantumPinball/ZAP/domain-lab/v1"])]:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            def run(args, *, check=True):
                return subprocess.run([openssl, *args], cwd=directory, check=check, capture_output=True)
            run(["genpkey", *key_options, "-out", "key.pem"])
            run(["pkey", "-in", "key.pem", "-pubout", "-out", "public.pem"])
            def sign(digest):
                (directory / "digest").write_bytes(digest)
                run(["pkeyutl", "-sign", "-inkey", "key.pem", "-in", "digest", "-out", "sig", *sig_options])
            def verifies(digest):
                (directory / "digest").write_bytes(digest)
                result = run(["pkeyutl", "-verify", "-pubin", "-inkey", "public.pem", "-in", "digest",
                              "-sigfile", "sig", *sig_options], check=False)
                return result.returncode == 0
            sign(signed)
            assert verifies(signed)
            assert all(not verifies(changed) for changed in variations)
            sign(base)
            assert verifies(base) and not verifies(signed)
        print(f"{name}: destination, source outpoint and underlying spend are signature-bound")
    print("Field framing, byte order and wrong-network checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--print-example", action="store_true", help="print the synthetic wire vector and exit")
    args = parser.parse_args()
    if args.print_example:
        print(json.dumps(wire_examples(args.tool.resolve()), indent=2))
    else:
        expected = json.loads(Path(__file__).with_name("tx-domain-vector.json").read_text())
        assert wire_examples(args.tool.resolve()) == expected
        check(args.tool.resolve(), args.openssl)
