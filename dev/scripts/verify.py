"""Verify the proposed signatures, workspace and actual crate archives with one toolchain."""

import argparse
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile
import tomllib

WORKSPACE = Path(__file__).resolve().parents[1]
APPENDIX = WORKSPACE.parent / "docs/design/api-contract.rs"
REQUIRED = {
    "Cargo.toml", "Cargo.toml.orig", "Cargo.lock", "README.md",
    "LICENSE-MIT", "LICENSE-APACHE", "src/lib.rs",
}
OFFLINE_EXAMPLES = {"minimal", "scheduler", "restart"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_archive(archive, package, output, cargo):
    """Check the allowlist before extracting regular files outside the workspace."""
    name = f"{package['name']}-{package['version']}"
    source = Path(package["manifest_path"]).parent
    examples = {target["name"]: target for target in package["targets"]
                if "example" in target["kind"]}
    files = set()
    with tarfile.open(archive, mode="r:gz") as crate:
        for member in crate:
            path = PurePosixPath(member.name)
            require(member.isfile() and path.parts[:1] == (name,) and ".." not in path.parts,
                    f"Unexpected archive entry in {name}")
            relative = str(path.relative_to(name))
            require(relative not in files, f"Duplicate archive entry in {name}")
            rust_input = relative.startswith(("src/", "examples/")) and relative.endswith(".rs")
            require(relative in REQUIRED or relative == ".cargo_vcs_info.json" or rust_input,
                    f"Unexpected file in {name}. Review the package allowlist.")
            files.add(relative)
        require(REQUIRED <= files, f"Missing required file in {name}")
        crate.extractall(output, filter="data")

    root = output / name
    for filename in ["LICENSE-APACHE", "LICENSE-MIT"]:
        require((root / filename).read_bytes() == (WORKSPACE.parent / filename).read_bytes(),
                f"License mismatch in {name}")
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    require(manifest["package"]["name"] == package["name"], "Package name mismatch")
    require(manifest["package"]["version"] == package["version"], "Package version mismatch")
    require(manifest["package"].get("repository") == package["repository"],
            f"Repository URL changed during packaging of {name}")
    if package["publish"] == []:
        require(manifest["package"].get("publish") in (False, []),
                f"Publication guard lost during packaging of {name}")
    require("workspace" not in manifest, "Expected a standalone normalized manifest")
    require({item["name"] for item in manifest.get("example", [])} == set(examples),
            f"Example targets changed during packaging of {name}")
    for target in examples.values():
        relative = Path(target["src_path"]).relative_to(source)
        require((root / relative).is_file(), f"Missing example in {name}")

    print(f"Checking {name} with {len(files)} files and {len(examples)} examples", flush=True)
    cargo("fetch", "--locked", cwd=root)
    for flags in ("--no-default-features", "--all-features"):
        cargo("check", "--frozen", "--all-targets", flags, cwd=root)
        cargo("test", "--frozen", flags, cwd=root)
    for example in sorted(OFFLINE_EXAMPLES.intersection(examples)):
        features = examples[example].get("required-features", [])
        flags = ["--features", ",".join(features)] if features else []
        cargo("run", "--frozen", "--example", example, "--no-default-features", *flags, cwd=root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("toolchain")
    parser.add_argument("--allow-dirty", action="store_true", help="Local package preview only")
    options = parser.parse_args()
    toolchain = "+" + options.toolchain

    def cargo(*args, cwd=WORKSPACE, capture=False):
        return subprocess.run(
            ["cargo", toolchain, *args], cwd=cwd, check=True,
            stdout=subprocess.PIPE if capture else None,
        ).stdout

    with tempfile.TemporaryDirectory(prefix="certwright-check-") as directory:
        output = Path(directory)
        subprocess.run(["rustc", toolchain, "--edition=2024", "-Dwarnings", "--crate-type=lib",
                        "--emit=metadata", APPENDIX, "-o", output / "api.rmeta"], check=True)
        cargo("fetch", "--locked")
        metadata = json.loads(cargo("metadata", "--frozen", "--no-deps",
                                    "--format-version=1", capture=True))
        packages = metadata["packages"]
        require({p["name"] for p in packages} == {"certwright", "certwright-mock"},
                "Review the package verification matrix for this workspace")
        workspace = tomllib.loads((WORKSPACE / "Cargo.toml").read_text(encoding="utf-8"))
        repository = workspace["workspace"]["package"].get("repository")
        require(repository and all(p["repository"] == repository for p in packages),
                "Both packages must use the workspace repository URL")
        if any(package["dependencies"] for package in packages):
            policy = tomllib.loads((WORKSPACE / "deny.toml").read_text(encoding="utf-8"))
            require(policy["licenses"].get("unused-license-exception") == "deny",
                    "Remove unused license exceptions and enforce denial with the first dependency")

        for flags in ("--no-default-features", "--all-features"):
            cargo("check", "--workspace", "--frozen", "--all-targets", flags)
            cargo("test", "--workspace", "--frozen", flags)

        for package in packages:
            features = set(package["features"]) - {"default"}
            selections = sorted(features)
            if {"https", "mtc"} <= features:
                selections.append("https,mtc")
            for selection in selections:
                flags = ["--frozen", "-p", package["name"], "--no-default-features",
                         "--features", selection]
                cargo("check", "--all-targets", *flags)
                cargo("test", *flags)

        dirty_flag = ["--allow-dirty"] if options.allow_dirty else []
        cargo("package", "--workspace", "--locked", *dirty_flag)
        for package in packages:
            filename = f"{package['name']}-{package['version']}.crate"
            archive = Path(metadata["target_directory"]) / "package" / filename
            verify_archive(archive, package, output, cargo)


if __name__ == "__main__":
    main()
