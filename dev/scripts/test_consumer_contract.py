"""Type-check valid and invalid Rust consumers of the packaged minimal client offline."""

import argparse
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import NamedTuple

DEV = Path(__file__).resolve().parents[1]
CONTROL = """
fn thumb(k: &AccountKey, c: &impl Crypto) -> AdapterResult<JwkThumbprint> { k.thumbprint(c) }
fn identity(k: &PublicKey, c: &impl Crypto) -> AdapterResult<KeyFingerprint> { k.fingerprint(c) }
fn associate(b: &PinBinding, p: PinId) -> ExclusionWitness { b.witness(p) }
fn pkcs10(data: &[u8], n: &DnsNames, c: &impl Crypto, l: &Limits) -> Result<CheckedCsr, CsrError> {
    CheckedCsr::from_der(data, n, c, l)
}
fn fixed() -> Signature { Signature::new([1; 64]) }
fn body(b: BodyLimits) -> AdapterResult<BodyBytes> { b.finish(Vec::new()) }
fn issue(req: AdmissionRequest<'_>) -> Admission<'_> { req.grant() }
fn charge(req: DispatchRequest<'_>) -> Dispatch { req.record(1) }
fn close(req: CloseRequest<'_>) -> UnsentProof { req.closed() }
fn start<T: Transport>(t: &T, req: Dispatched<'_>) { let _future = t.start(req); }
fn consume_safely(req: Dispatched<'_>) -> AdapterResult<Received<()>> { req.refuse_local(503, []) }
fn redacted(s: DirectorySnapshot) -> String { format!("{s:?}") }
"""


class Case(NamedTuple):
    source: str
    code: str | None
    detail: str
    optional_code: str | None = None

    def matches(self, diagnostics):
        if self.optional_code and len(diagnostics) == 2:
            diagnostics = [d for d in diagnostics if d[0] != self.optional_code]
        if len(diagnostics) != 1:
            return False
        code, message = diagnostics[0]
        return code == self.code and self.detail in message


def invalid_examples():
    """Each snippet is a separate crate so one failure cannot mask another."""
    for kind in ("Permit", "DispatchRequest", "Dispatched"):
        yield Case(
            f"fn reject<'a>() -> {kind}<'a> {{ {kind} {{}} }}", None, "private fields"
        )
    for kind in ("Plan", "Allocation", "DispatchReceipt", "UnsentProof"):
        yield Case(f"fn reject() -> {kind} {{ {kind} {{}} }}", None, "private fields")
    for kind in (
        "BodyBytes",
        "Received<()>",
        "Deadline",
        "DirectorySnapshot",
        "DnsName",
        "DnsNames",
        "CheckedCsr",
        "PublicKey",
        "AccountKey",
        "KeyFingerprint",
        "JwkThumbprint",
        "PinBinding",
        "ExclusionWitness",
        "ReleaseProof",
        "AccountClaim",
        "EabHandle",
    ):
        name = kind.partition("<")[0]
        yield Case(f"fn invalid() -> {kind} {{ {name} {{}} }}", None, "private fields")

    for source in (
        "fn reject(req: AllocationRequest<'_>, id: AttemptId) { req.allocated(id); req.allocated(id); }",
        "fn reject(req: AdmissionRequest<'_>) { req.grant(); req.grant(); }",
        "fn reject(p: Permit<'_>) { let _a = Admission::Grant(p); let _b = Admission::Grant(p); }",
        "fn reject(req: DispatchRequest<'_>) { req.deny(); req.record(1); }",
        "fn reject(req: DispatchRequest<'_>, delay: Deferral) { req.defer(delay); req.record(1); }",
        "fn reject(req: DispatchRequest<'_>) { req.record(1); req.record(1); }",
        "fn reject(req: CloseRequest<'_>) { req.closed(); req.closed(); }",
        "fn reject(r: DispatchReceipt) { let _a = Dispatch::Recorded(r); let _b = Dispatch::Recorded(r); }",
        (
            "fn check(mut plan: ApprovedAddresses, peer: std::net::SocketAddr) "
            "{ let _ = plan.verify_peer(peer); let _ = plan.next_address(); }"
        ),
        "fn invalid(b: BodyLimits) { let _ = b.finish(vec![]); let _ = b.finish(vec![]); }",
        "fn invalid(g: Dispatched<'_>) { let _ = g.refuse::<()>(503); let _ = g.refuse_local::<()>(503, []); }",
        "fn invalid<T: Transport>(t: &T, g: Dispatched<'_>) { drop(t.start(g)); drop(t.start(g)); }",
    ):
        yield Case(source, "E0382", "moved value")

    for kind in ("Permit", "DispatchRequest", "CloseRequest", "Dispatched"):
        yield Case(
            f"fn reject(p: {kind}<'_>) -> {kind}<'static> {{ p }}",
            None,
            "lifetime may not live long enough",
        )
    yield Case(
        "fn reject(p: AdmissionRequest<'_>) -> Admission<'static> { p.grant() }",
        None,
        "lifetime may not live long enough",
    )
    for source in (
        "fn reject(p: Permit<'_>) { let _ = p.clone(); }",
        "fn reject(p: DispatchReceipt) { let _ = p.clone(); }",
        "fn check(plan: ApprovedAddresses) { let _ = plan.clone(); }",
        "fn invalid(g: BodyLimits) { let _ = g.clone(); }",
        "fn invalid(g: BodyBytes) { let _ = g.clone(); }",
        "fn invalid(g: Received<()>) { let _ = g.clone(); }",
    ):
        yield Case(source, "E0599", "no method named `clone`")

    for source in (
        'fn check(t: Target) { let _ = format!("{t}"); }',
        'fn check(t: DirectoryUrl) { let _ = format!("{t}"); }',
        'fn invalid(s: DirectorySnapshot) { let _ = format!("{s}"); }',
    ):
        yield Case(source, "E0277", "std::fmt::Display")
    for kind in (
        "AccountKey",
        "Signature",
        "EabHandle",
        "PublicKey",
        "CheckedCsr",
        "KeyFingerprint",
        "PinBinding",
        "DnsName",
        "DnsNames",
    ):
        yield Case(
            f'fn invalid(value: {kind}) {{ let _ = format!("{{value}}"); }}',
            "E0277",
            "std::fmt::Display",
        )

    def mismatch(given, expected, arg="v"):
        return Case(
            f"fn invalid({arg}: {given}) -> {expected} {{ {arg} }}",
            "E0308",
            f"expected `{expected}`, found `{given}`",
        )

    yield mismatch("OperationId", "AttemptId", "id")
    yield mismatch("ProviderId", "JournalId", "id")
    for given, expected in (
        ("JwkThumbprint", "KeyFingerprint"),
        ("KeyFingerprint", "JwkThumbprint"),
        ("Digest", "KeyFingerprint"),
        ("Signature", "Digest"),
        ("AccountKey", "PublicKey"),
        ("PublicKey", "AccountKey"),
        ("DnsName", "String"),
        ("DnsNames", "DnsName"),
        ("CheckedCsr", "PublicKey"),
        ("AccountClaim", "AccountRole"),
        ("PinId", "AttemptId"),
        ("JournalId", "RegistryId"),
        ("ExclusionWitness", "ReleaseProof"),
        ("AccountId", "ProviderId"),
    ):
        yield mismatch(given, expected)
    yield Case(
        "fn reject<T: Transport>(t: &T, p: Permit<'_>) { let _future = t.start(p); }",
        "E0308",
        "expected `Dispatched<'_>`, found `Permit<'_>`",
    )
    yield Case(
        "fn reject<T: Transport>(t: &T, r: DispatchReceipt) { let _future = t.start(r); }",
        "E0308",
        "expected `Dispatched<'_>`, found `DispatchReceipt`",
    )
    yield Case(
        "fn reject<T: Transport>(t: &T, b: T::Body) { let _future = t.read(b, 123); }",
        "E0308",
        "expected `BodyLimits`, found integer",
    )
    yield Case(
        "fn invalid() -> Signature { Signature::new([1; 63]) }",
        "E0308",
        "expected an array with a size of 64, found one with a size of 63",
    )

    for module in ("jose", "nonce", "exchange"):
        yield Case(
            f"use certwright::{module};", "E0603", f"module `{module}` is private"
        )
    yield Case(
        "fn reject() { let _ = certwright::transport::prepare; }",
        "E0603",
        "module `transport` is private",
        # Naming the private generic function can also leave its type argument unknown.
        optional_code="E0283",
    )
    for kind in ("AwsLcCrypto", "AwsLcSigner"):
        yield Case(
            f"use certwright::{kind};",
            "E0432",
            f"unresolved import `certwright::{kind}`",
        )
    for method in ("fenced", "settled"):
        yield Case(
            f"fn invalid(b: PinBinding) -> ReleaseProof {{ ReleaseProof::{method}(b) }}",
            "E0624",
            f"associated function `{method}` is private",
        )
    yield Case(
        "fn invalid() -> BodyLimits { BodyLimits::new(1, None) }",
        "E0624",
        "associated function `new` is private",
    )
    yield Case("fn invalid(mut g: BodyLimits) { g.cap += 1; }", "E0616", "field `cap`")
    yield Case(
        "fn check(mut policy: RoutingPolicy) { policy.framing = FramingPolicy::RawHttp1; }",
        "E0616",
        "field `framing`",
    )
    yield Case(
        "fn check() -> ResolvedAddresses { ResolvedAddresses(vec![]) }",
        "E0423",
        "private fields",
    )
    yield Case(
        "fn check(t: Target) -> DirectoryUrl { DirectoryUrl(t) }",
        "E0423",
        "private fields",
    )
    yield Case(
        "fn check() -> ApprovedAddresses "
        "{ ApprovedAddresses { candidates: vec![].into_iter(), selected: None } }",
        "E0451",
        "fields `candidates` and `selected`",
    )
    yield Case(
        """struct R;
        impl Resolver for R {
            async fn resolve(&self, _: &str, _: &Limits) -> AdapterResult<ResolvedAddresses> {
                let value = std::rc::Rc::new(1);
                std::future::pending::<()>().await;
                drop(value);
                Err(AdapterError::Failed)
            }
        }""",
        None,
        "future cannot be sent between threads safely",
    )
    for kind, variants in (
        ("NonceStatus", ("Missing", "Multiple", "Invalid", "Valid")),
        ("KeyAlgorithm", ("P256", "P384", "MlDsa44", "MlDsa65", "MlDsa87")),
    ):
        pattern = " | ".join(f"{kind}::{variant}" for variant in variants)
        yield Case(
            f"fn invalid(v: {kind}) {{ match v {{ {pattern} => () }} }}",
            "E0004",
            "`_` not covered",
        )


def packaged_client(root, toolchain, env):
    """Build the archive under its own lock and return rustc's dependency flags."""
    cargo = ["cargo", f"+{toolchain}"]
    subprocess.run(
        [*cargo, "package", "--quiet", "--frozen", "--no-verify", "-p", "certwright"],
        cwd=DEV,
        env=env,
        check=True,
    )
    (archive,) = (root / "target/package").glob("certwright-*.crate")
    with tarfile.open(archive) as package:
        package.extractall(root, filter="data")
    client = root / archive.stem

    # Keep even a nested temporary directory independent of the enclosing workspace.
    (root / "Cargo.toml").write_text(
        f'[workspace]\nmembers = ["{client.name}"]\nresolver = "3"\n', encoding="utf-8"
    )
    shutil.copyfile(client / "Cargo.lock", root / "Cargo.lock")
    output = subprocess.check_output(
        [
            *cargo,
            "check",
            "--quiet",
            "--frozen",
            "--lib",
            "--no-default-features",
            "--message-format=json-render-diagnostics",
        ],
        cwd=root,
        env=env,
    )
    artifacts = [
        event
        for event in map(json.loads, output.splitlines())
        if event["reason"] == "compiler-artifact"
        and "custom-build" not in event["target"]["kind"]
    ]
    (library,) = (a for a in artifacts if a["target"]["name"] == "certwright")
    (metadata,) = map(Path, library["filenames"])
    # Cargo can use a separate output directory for each dependency.
    paths = {Path(file).parent for a in artifacts for file in a["filenames"]}
    if (
        library["features"]
        or Path(library["manifest_path"]) != client / "Cargo.toml"
        or metadata.suffix != ".rmeta"
        or not all(path.resolve().is_relative_to(root) for path in paths)
    ):
        raise SystemExit("Expected an isolated client with no enabled features")
    return [
        f"--extern=certwright={metadata}",
        *(f"-Ldependency={p}" for p in sorted(paths)),
    ]


def errors(stderr):
    """Use only primary diagnostics, never rendered snippets, notes or summaries."""
    for error in map(json.loads, stderr.splitlines()):
        primary = [span for span in error["spans"] if span["is_primary"]]
        if error["level"] != "error" or not primary:
            continue
        code = error["code"]["code"] if error["code"] else None
        labels = [span["label"] for span in primary if span["label"]]
        yield code, " ".join([error["message"], *labels])


def check_consumers(root, toolchain, env, dependencies, examples):
    # Cargo has already resolved and checked all dependencies under the package lock.
    # Give each external crate just one direct dependency. No example is executed.
    def compile_source(source):
        return subprocess.run(
            [
                "rustc",
                f"+{toolchain}",
                "--edition=2024",
                "--crate-type=lib",
                "--emit=metadata",
                "--crate-name=consumer",
                "--error-format=json",
                *dependencies,
                "-",
            ],
            input=f"#![allow(dead_code, unused_imports)]\nuse certwright::*;\n{source}\n",
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    control = compile_source(CONTROL)
    if control.returncode or not (root / "libconsumer.rmeta").is_file():
        raise SystemExit(f"Positive control failed with {list(errors(control.stderr))}")
    print(f"{toolchain} accepted the positive control", flush=True)

    for case in examples:
        result = compile_source(case.source)
        actual = list(errors(result.stderr))
        if result.returncode != 1 or not case.matches(actual):
            raise SystemExit(
                f"Expected {case.code or ''} {case.detail} for {case.source}\n"
                f"rustc exited with {result.returncode} and reported {actual}"
            )
    print(f"{toolchain} rejected all {len(examples)} examples for the expected reasons")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("toolchain", choices=("1.99.0", "1.100.1", "stable"))
    args = parser.parse_args()
    examples = list(invalid_examples())
    sources = {"".join(case.source.split()) for case in examples}
    if len(examples) != 95 or len(sources) != 95:
        raise SystemExit("Expected 95 distinct invalid consumers")
    with tempfile.TemporaryDirectory(prefix="certwright-contract-") as work:
        root = Path(work).resolve()
        env = dict(
            os.environ,
            CARGO_NET_OFFLINE="true",
            CARGO_BUILD_JOBS="1",
            CARGO_TARGET_DIR=str(root / "target"),
            CARGO_BUILD_BUILD_DIR=str(root / "build"),
            RUSTUP_AUTO_INSTALL="0",
        )
        dependencies = packaged_client(root, args.toolchain, env)
        check_consumers(root, args.toolchain, env, dependencies, examples)


if __name__ == "__main__":
    main()
