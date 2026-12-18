# Checking the workspace

For a quick scaffold check run `cargo test --manifest-path dev/Cargo.toml --workspace --locked` from
the repository root. No Rust tests, runnable examples or optional features exist yet. Run
`node docs/vectors/check.mjs` for the separate [offline vectors](docs/vectors/README.md). A green
scaffold job does not meet the [protocol gates](docs/design/15-testing.md).

## Local checks and CI

Use rustup with Rust 1.99.0 (MSRV), stable and 1.100.1, Python 3.12 or newer, cargo-deny 0.20.2 and
[Node.js](.node-version) with npm. Install Clippy and rustfmt on 1.100.1. Pin the strict lint and
format toolchain so new stable lints enter through a reviewed update. Keep testing on rolling
stable. From the root of a clean checkout run

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run format:check
npm run vectors
cd dev
cargo +1.100.1 fmt --all --check
rustfmt +1.100.1 --check --edition 2024 ../docs/design/api-contract.rs
cargo +1.100.1 clippy --workspace --locked --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo +1.100.1 doc --workspace --locked --all-features --no-deps
python3 scripts/verify.py 1.99.0
python3 scripts/verify.py stable
cargo deny check
```

The [CI workflow](.github/workflows/ci.yml) runs on Linux on pull requests and pushes to main. The
[tooling lockfile](package-lock.json) pins Prettier with an integrity digest. Updating the pinned
actions, formatter, Node.js or lint toolchain requires rerunning these checks. Downloading tools,
dependencies and security advisories uses the network. All tests must work without external services
or credentials. Frozen Cargo commands constrain Cargo itself. They do not prevent arbitrary test
code from opening sockets.

## What the verification script checks

[verify.py](dev/scripts/verify.py) type-checks the [signature appendix](docs/design/api-contract.rs)
as a standalone Rust 2024 library, then runs the following checks on each toolchain.

1. Fetch locked dependencies. Check all targets and run tests separately with no default features
   and all features. Keep the regular test command for doctests.
   [Cargo normally compiles examples](https://doc.rust-lang.org/cargo/commands/cargo-test.html#target-selection)
   without running their main functions.
2. On the first workspace dependency, prune unused study exceptions and set the
   [license gate](dev/deny.toml) to deny unused exceptions. As features land, check all targets and
   run tests for each one alone with defaults disabled and the combined `https,mtc` selection when
   both exist. Review new feature interactions separately.
3. Check that both packages use the workspace repository URL. Build both locked packages. Inspect
   the archive allowlist, licenses, manifest, sources, generated lockfile and example targets.
   Verify that the repository URL and any publication guard survive packaging. Extract to a
   temporary directory outside the workspace. Check all targets and run tests there under both
   feature selections.
4. Run each present offline example named `minimal`, `scheduler` or `restart` from the extracted
   crate with its declared required features. The script reports how many example targets exist. The
   client manifest reserves `examples/**` for these future files. A count of zero does not meet
   PACKAGE or the API freeze gate.

For uncommitted local changes only, append `--allow-dirty` to each Python invocation. This mode is a
preview. Require a clean checkout for release evidence. The metadata check runs locally. Confirm
public reachability at the [publication gate](docs/design/17-open-points.md). No check publishes a
package. Keep [external checks](live/README.md) separate and opt-in.

## Private reporting check

The [security policy](SECURITY.md) covers both packages. Defer these checks while the repository is
private. Run them outside CI and record the date and outcome of each check separately, without
names, private links or report contents.

1. **If the repository becomes public**, confirm the visibility of `dcl-group/certwright` before
   enabling
   [private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository)
   for that repository and
   [read the setting back](https://docs.github.com/en/rest/repos/repos#check-if-private-vulnerability-reporting-is-enabled-for-a-repository).
   Expect `enabled: true`. A policy file alone cannot enable reporting.
2. **After activation**, check that the default branch contains `SECURITY.md` and
   [the private form](.github/VULNERABILITY_REPORT.yml). From a signed-in account without admin or
   security privileges, open **Security → Advisories → Report a vulnerability**. Verify the
   repository, synthetic-data warning and affected component field. These distinguish the intended
   form from GitHub's default. No submission is needed to check the form.
3. **Before the first release**, verify that a designated maintainer has security notifications
   enabled. Coordinate an explicitly authorized delivery test with that maintainer. Use a harmless
   synthetic report labeled as a channel test. Confirm private receipt and close it privately. Never
   publish a test advisory or request a CVE for it. List supported versions in the policy.
