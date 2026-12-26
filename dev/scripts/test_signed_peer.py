"""Exercise fixed signing inputs, the loopback mock and an optional offline Node.js recipient."""

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

DEV = Path(__file__).resolve().parents[1]
TARGET = "exchange::tests::signing::loopback::"
VECTORS = "jose::tests::vectors::"
REFERENCE = "jose::tests::reference::"


def prepare(dest, *, node):
    """Keep the original production sources unchanged in both the checkout and the test."""
    for name in ("Cargo.toml", "Cargo.lock", "clippy.toml", "rustfmt.toml"):
        if (DEV / name).is_file():
            shutil.copyfile(DEV / name, dest / name)
    for name in ("certwright", "mock"):
        source = DEV / name
        shutil.copytree(source / "src", dest / name / "src")
        for file in ("Cargo.toml", "LICENSE-APACHE", "LICENSE-MIT", "README.md"):
            shutil.copyfile(source / file, dest / name / file)
    # The independent mock and the repository fixtures stay outside the client archive.
    root = dest / "certwright"
    # Cargo validates explicitly declared example paths when loading the client manifest.
    shutil.copytree(DEV / "certwright/examples", root / "examples")
    install(root / "src/exchange/tests/signing.rs", "signed_peer", "loopback", "https")
    shutil.copyfile(
        DEV / "certwright/tests/support/account_retry.rs",
        root / "src/exchange/tests/signing/account_retry.rs",
    )
    tests = root / "src/jose/tests.rs"
    install(tests, "jws_vectors", "vectors", "aws-lc-rs")
    for filename in ("classic.json", "flow.json", "requests.json"):
        shutil.copyfile(
            DEV.parent / "docs/vectors" / filename, tests.with_suffix("") / filename
        )
    if node:
        install(tests, "jws_reference", "reference", "aws-lc-rs")
        root.chmod(0o700)
        shutil.copyfile(DEV / "scripts/jws_reference.mjs", root / "jws_reference.mjs")


def install(parent, filename, name, feature):
    """Add a test module only in the temporary tree, including on read-only archives."""
    directory = parent.with_suffix("")
    parent.parent.chmod(0o700)
    directory.mkdir(exist_ok=True)
    directory.chmod(0o700)
    parent.chmod(0o600)
    shutil.copyfile(
        DEV / f"certwright/tests/support/{filename}.rs", directory / f"{name}.rs"
    )
    with parent.open("a", encoding="utf-8") as file:
        file.write(f'\n#[cfg(feature = "{feature}")]\nmod {name};\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("toolchain", choices=("1.99.0", "1.101.0", "stable"))
    parser.add_argument("--lint", action="store_true")
    parser.add_argument(
        "--node",
        action="store_true",
        help="also check freshly signed JWS records with the pinned Node.js",
    )
    args = parser.parse_args()
    filters = [TARGET, VECTORS]
    extra_sources = [DEV / "certwright/tests/support/jws_vectors.rs"]
    if args.node:
        version = subprocess.check_output(
            ["node", "-p", "process.versions.node"], text=True
        )
        if version.strip() != (DEV.parent / ".node-version").read_text().strip():
            raise SystemExit("Install the Node.js version in .node-version")
        filters.append(REFERENCE)
        extra_sources.append(DEV / "certwright/tests/support/jws_reference.rs")
    with tempfile.TemporaryDirectory(prefix="certwright-signed-") as work:
        dest = Path(work)
        prepare(dest, node=args.node)
        # A pinned offline toolchain may provide Cargo and rustc directly without rustup.
        native = args.toolchain != "stable" and all(
            subprocess.check_output([program, "-V"], text=True).split()[1]
            == args.toolchain
            for program in ("rustc", "cargo")
        )
        cargo = ["cargo"] if native else ["cargo", f"+{args.toolchain}"]
        flags = ["--frozen", "--features", "https", "-p", "certwright"]
        # The reference executable embeds this copy's manifest path. Keep final and
        # intermediate artifacts private to the same lifetime, even under inherited overrides.
        environment = dict(
            os.environ,
            CARGO_NET_OFFLINE="true",
            CARGO_TARGET_DIR=str(dest / "target"),
            CARGO_BUILD_BUILD_DIR=str(dest / "build"),
        )
        if args.lint:
            subprocess.run(
                [
                    "rustfmt",
                    *cargo[1:],
                    "--check",
                    "--edition",
                    "2024",
                    DEV / "certwright/tests/support/signed_peer.rs",
                    *extra_sources,
                ],
                cwd=DEV,
                env=environment,
                check=True,
            )
            subprocess.run(
                [*cargo, "clippy", *flags, "--tests", "--", "-D", "warnings"],
                cwd=dest,
                env=environment,
                check=True,
            )
        # Cargo accepts a filter that matched no tests. Verify the exact test inventory first.
        inventory = subprocess.check_output(
            [*cargo, "test", *flags, "--lib", "--", "--list", *filters],
            cwd=dest,
            env=environment,
            text=True,
        )
        expected = {
            TARGET + name + ": test"
            for name in (
                "empty_paths_preserve_signed_bytes_and_wait_for_the_receipt",
                "public_contact_change_retries_only_the_rejected_kid_request",
                "public_lookup_and_read_keep_distinct_retry_credentials",
                "public_registration_binds_the_original_credential_on_the_sixth_post",
                "rejection_and_eab_over_both_tls_versions",
                "the_sixth_post_can_succeed_but_a_lower_budget_still_wins",
                "the_nonce_get_problem_limit_applies_to_both_wire_encodings",
                "volatile_rejection_and_lost_delivery_stop",
            )
        }
        expected.update(
            {
                VECTORS
                + "the_original_seven_requests_match_before_and_after_signing: test",
                VECTORS + "both_hs256_bindings_match_the_original_segments: test",
            }
        )
        if args.node:
            expected.add(
                REFERENCE
                + "independent_recipient_checks_each_width_and_wire_limit: test"
            )
        names = [line for line in inventory.splitlines() if line.endswith(": test")]
        if len(names) != len(expected) or set(names) != expected:
            raise SystemExit("Unexpected signed peer test inventory")
        subprocess.run(
            [*cargo, "test", *flags, "--lib", "--", *filters],
            cwd=dest,
            env=environment,
            check=True,
        )


if __name__ == "__main__":
    main()
