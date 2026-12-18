"""Build the isolated targets and run reproducible, offline libFuzzer campaigns."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parents[1] / "docs" / "vectors"
TARGETS = ("url", "json", "link", "retry", "framing")
ENV = {**os.environ, "CARGO_NET_OFFLINE": "true", "ASAN_OPTIONS": "quarantine_size_mb=32"}
SEED = 19012


def seeds():
    """Combine the independent HTTP cases with synthetic structural boundaries."""
    http = json.loads((VECTORS / "http.json").read_bytes())
    base = b"https://ca.example/"
    directory = b'{"newNonce":"https://ca.example/n","newAccount":"https://ca.example/a",'
    directory += b'"newOrder":"https://ca.example/o"'
    batches = {
        "url": [
            b"../a?x=%2f&x=%2F&y=",
            b"?",
            b"/%2e.",
            b"//a@other.example/",
            b"https://[::1]:443/",
            b"https://0x7f.1/",
            b"./" * 4096,
            b"a/" + b"/" * 8150 + b"/..",
            b"\xff",
            http["base"].encode(),
        ],
        "json": [
            directory + b"}",
            directory + b"}{}",
            directory + b',"meta":{"profiles":{"a":"data:,"}}}',
            directory + rb',"x":{"type":1,"t\u0079pe":2}}',
            b'{"unknown":"\xff"}',
            b'{"type":"urn:ietf:params:acme:error:rateLimited","status":403}',
            b'{"type":"urn:test","subproblems":[{"type":"urn:other"}]}',
        ],
        "link": [b"\0".join(v.encode() for v in case["fields"]) for case in http["links"]],
        "retry": [
            b"\0".join(v.encode() for v in [case.get("date", ""), *case["fields"]]) for case in http["retry"]
        ],
        "framing": [
            b"L0",
            b"L2\0L02",
            b"L1, 1",
            b"L0\0Tchunked",
            b"Tchunked\0L1",
            b"Tchunked",
            b"RDate",
            b"Uh2c",
            b"Aupgrade",
            b"Cidentity",
            b"Cgzip",
            b"L\xff",
        ],
    }
    for n in (511, 512, 513, 8191, 8192, 8193):
        batches["url"].append(base.ljust(n, b"a"))
    for n in (65535, 65536, 65537):
        batches["json"].append((directory + b"}").ljust(n))
        batches["framing"].append(b"X" * n)
    for n in (31, 32, 33):
        batches["json"].append(directory + b',"x":' + b"[" * (n - 1) + b"]" * (n - 1) + b"}")
        batches["link"].append(b",".join([b"<b>; rel=alternate"] * n))
    for n in (255, 256, 257):
        batches["framing"].append(b"\0".join([b"Xv"] * (n - 1)))
    return batches


def seed_directory(directory, values):
    directory.mkdir()
    digest = hashlib.sha256()
    for data in sorted(set(values)):
        digest.update(len(data).to_bytes(4, "big"))
        digest.update(data)
        (directory / hashlib.sha256(data).hexdigest()).write_bytes(data)
    return digest.hexdigest()


def output(*args):
    return subprocess.check_output(args, cwd=HERE, env=ENV, text=True, timeout=60).strip()


def campaign(executable, root, name, inputs, seconds):
    work = root / name
    work.mkdir()
    digest = seed_directory(work / "corpus", inputs)
    cap = 8193 if name == "url" else 65537
    print(f"{name} initial corpus SHA-256 {digest}", flush=True)
    log = work / "run.log"
    with log.open("wb") as stream:
        result = subprocess.run(
            [
                executable,
                "corpus",
                f"-seed={SEED}",
                f"-max_total_time={seconds}",
                f"-max_len={cap}",
                "-timeout=2",
                "-rss_limit_mb=1024",
                "-malloc_limit_mb=64",
                "-print_final_stats=1",
                "-print_pcs=0",
            ],
            check=False,
            cwd=work,
            env=ENV,
            stdout=stream,
            stderr=subprocess.STDOUT,
            timeout=seconds + 90,
        )
    text = log.read_text(encoding="utf-8", errors="replace")
    completed = re.search(r"Done (\d+) runs in (\d+) second", text)
    peak = re.search(r"stat::peak_rss_mb:\s*(\d+)", text)
    if result.returncode or not completed or not peak or int(completed[2]) < seconds:
        raise SystemExit(f"{name} failed or stopped early. Inspect {log} and minimize the saved input.")
    print(f"{name} passed {completed[1]} executions in {completed[2]} seconds, peak RSS {peak[1]} MiB")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS)
    parser.add_argument("--seconds", type=int, default=60, help="Seconds per target (at least 60)")
    parser.add_argument("--toolchain", default="nightly")
    args = parser.parse_args()
    if args.seconds < 60:
        parser.error("use at least 60 seconds per target")
    toolchain = "+" + args.toolchain
    build = HERE / "target" / "instrumented"
    build.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="run-", dir=build.parent))
    compiler = output("rustc", toolchain, "-Vv")
    host = next(line.split()[1] for line in compiler.splitlines() if line.startswith("host:"))
    print(f"{compiler}\n{output('cargo', toolchain, 'fuzz', '--version')}\nSeed {SEED}, results {root}")
    lock = (HERE / "Cargo.lock").read_bytes()
    output("cargo", toolchain, "metadata", "--frozen", "--format-version=1")
    subprocess.run(
        ["cargo", toolchain, "fuzz", "build", "--fuzz-dir", HERE, "--target-dir", build],
        cwd=HERE.parent,
        env=ENV,
        check=True,
        timeout=900,
    )
    if (HERE / "Cargo.lock").read_bytes() != lock:
        raise SystemExit("Fuzz build changed the reviewed lockfile")
    for name, inputs in seeds().items():
        if args.target is None or args.target == name:
            campaign(build / host / "release" / name, root, name, inputs, args.seconds)


if __name__ == "__main__":
    main()
