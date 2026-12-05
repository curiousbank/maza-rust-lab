"""Compare the Rust reader with the Python wallet on fixed and boundary inputs."""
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
    scripts += [record_script("message", b"q" * n).hex() for n in (1, 70, 71, 75)]
    scripts += [record_script("message", "snow ☃\n".encode()).hex(),
                record_script("file", b"\x00\xff", b"application/x-test+v1").hex(),
                record_script("file", b"", b"a/b").hex()]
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
    print(f"PASS: {len(scripts)} Rust/Python record cases, including all three signed wallet fixtures")


if __name__ == "__main__":
    main(sys.argv[1])
