"""Cross-check all five CSR profiles with a locally installed OpenSSL. No CA or external network."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path

DEV = Path(__file__).resolve().parents[1]
# RFC 5480 §2, RFC 9881 sections 2–4 and design §5.4. The EC options select named curves.
ALGORITHMS = {
    "p256": ("ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-sha256"),
    "p384": ("ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-sha384"),
    "ml44": ("ML-DSA-44",),
    "ml65": ("ML-DSA-65",),
    "ml87": ("ML-DSA-87",),
}
# RFC 8555 §7.4. The common name also occurs as a DNS SAN. Organization is independent.
CASES = {
    "ordinary": ["leaf.test"],
    "wildcard": ["*.leaf.test"],
    "combined": ["leaf.test", "*.leaf.test"],
}


def openssl(*args, data=b""):
    """Keep test material and lower-level diagnostics out of routine output."""
    process = subprocess.run(
        ["openssl", *args],
        input=data,
        capture_output=True,
        timeout=30,
        check=False,
        env=dict(os.environ, OPENSSL_CONF=os.devnull, LC_ALL="C"),
    )
    if process.returncode:
        raise SystemExit(
            f"OpenSSL {args[0]} failed. Check support for the five required profiles."
        )
    return process.stdout, process.stderr


def inputs(root):
    cases = root / "cases"
    cases.mkdir()
    for profile, options in ALGORITHMS.items():
        for case, names in CASES.items():
            san = ",".join("DNS:" + name for name in names)
            # All keys are ephemeral. Send the unused private-key output to the null device.
            request, _ = openssl(
                "req",
                "-config",
                os.devnull,
                "-new",
                "-newkey",
                *options,
                "-batch",
                "-noenc",
                "-keyout",
                os.devnull,
                "-outform",
                "DER",
                "-subj",
                "/O=Local Fixture/CN=" + names[0],
                "-addext",
                "subjectAltName=" + san,
            )
            parse = ("req", "-config", os.devnull, "-inform", "DER", "-noout")
            out, diagnostic = openssl(*parse, "-verify", data=request)
            if b"self-signature verify OK" not in out + diagnostic:
                raise SystemExit("OpenSSL did not confirm the CSR self-signature")
            public, _ = openssl(*parse, "-pubkey", data=request)
            spki, _ = openssl("pkey", "-pubin", "-outform", "DER", data=public)
            for suffix, value in {
                "der": request,
                "spki": spki,
                "digest": hashlib.sha256(request).digest(),
                "key": hashlib.sha256(spki).digest(),
            }.items():
                (cases / f"{profile}-{case}.{suffix}").write_bytes(value)
    print(
        f"OpenSSL verified {len(CASES) * len(ALGORITHMS)} fresh CSR signatures",
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("toolchain", choices=("1.99.0", "stable", "1.100.1"))
    parser.add_argument("--lint", action="store_true")
    args = parser.parse_args()
    version, _ = openssl("version")
    print(version.decode("ascii").strip(), flush=True)
    cargo = ["cargo", f"+{args.toolchain}"]
    with tempfile.TemporaryDirectory(prefix="certwright-csr-") as work:
        root = Path(work)
        inputs(root)
        (root / "tests").mkdir()
        consumer = DEV / "scripts/csr_interop.rs"
        shutil.copyfile(consumer, root / "tests/csr.rs")
        path = json.dumps(str(DEV / "certwright"))
        (root / "Cargo.toml").write_text(
            '[workspace]\n[package]\nname = "certwright-csr-consumer"\nversion = "0.0.0"\n'
            'edition = "2024"\npublish = false\n[dependencies]\n'
            f'certwright = {{ path = {path}, default-features = false, features = ["aws-lc-rs"] }}\n',
            encoding="utf-8",
        )
        shutil.copyfile(DEV / "Cargo.lock", root / "Cargo.lock")
        environment = dict(os.environ, CARGO_NET_OFFLINE="true")
        build = Path(environment.get("CARGO_TARGET_DIR", root / "target")).resolve()
        environment.update(
            CARGO_TARGET_DIR=str(build), CARGO_BUILD_BUILD_DIR=str(build / "build")
        )

        def run(*command):
            subprocess.run(command, cwd=root, env=environment, check=True)

        run(*cargo, "check", "--offline", "--tests")
        packages_used = packages(root)
        if not packages_used or not packages_used <= packages(DEV):
            raise SystemExit(
                "CSR consumer dependency versions differ from the workspace"
            )
        if any(
            name in {"tokio", "rustls", "hyper", "rcgen"}
            for name, _, _ in packages_used
        ):
            raise SystemExit("Unexpected transport dependency in the CSR consumer")
        if args.lint:
            run("rustfmt", f"+{args.toolchain}", "--edition=2024", "--check", consumer)
            run(
                *cargo,
                "clippy",
                "--frozen",
                "--tests",
                "--",
                "-D",
                "warnings",
                "-D",
                "clippy::pedantic",
            )
        run(*cargo, "test", "--frozen", "--test", "csr")


def packages(root):
    lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
    return {
        (p["name"], p["version"], p["checksum"])
        for p in lock["package"]
        if "source" in p
    }


if __name__ == "__main__":
    main()
