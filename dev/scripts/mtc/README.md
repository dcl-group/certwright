# Replay one verified MTC pair offline

Use a trusted checkout containing this driver and `verified.rs`, Python 3.12 or newer on Linux or
macOS, Git, rustup, and a preinstalled Rust 1.99.0 or 1.101.0 toolchain. Prepare the locked Cargo
dependencies and native build tools in advance. The experiment uses loopback only.

An independent verifier must authenticate one synthetic issuance and both proof classes, including
the issuer, cosigner policy, checkpoint consistency, time and leaf identity. Use the
[MTC-09 §8.2.1](https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-09.html#section-8.2.1)
example CA 32473.100, log 8 and landmark 42, with test entry 66 and an ML-DSA-44 subject for
`leaf.test`. Keep private keys and live account data out of the input directory.

Supply these twelve public files together, each a regular file of 1–65,536 bytes. The driver refuses
symbolic links for the input directory and every named file. It ignores other files.

| Files                                | Required contents                                                                                                                                                                                                                                  |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `request.der`, `csr.base64url`       | Signed PKCS #10 request and the same bytes in unpadded base64url without a newline.                                                                                                                                                                |
| `leaf.spki`, `tbs.der`               | DER SubjectPublicKeyInfo of the request and the complete DER TBSCertificate shared by both responses. Include the outer sequence in each file.                                                                                                     |
| `entry.hash`                         | The verifier's 32 raw bytes for the reconstructed log entry under [MTC-09 §7.2](https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-09.html#section-7.2).                                                                          |
| `standalone.der`, `landmark.der`     | The standalone and landmark-relative certificates in DER, including their respective proofs.                                                                                                                                                       |
| `standalone.props`, `landmark.props` | Each original binary property list under [TAI-08 §7](https://www.ietf.org/archive/id/draft-ietf-tls-trust-anchor-ids-08.html#section-7). Use the [test anchor IDs and group ranges](../../../docs/verification/phase-9.md#delivery-and-selection). |
| `standalone.pem`                     | Ordinary PEM containing only the standalone certificate.                                                                                                                                                                                           |
| `cert_66_0.pem`, `cert_66_1.pem`     | Extended PEM for each path in that order. Place the certificate properties block immediately before the matching certificate.                                                                                                                      |

Obtain the expected digest independently from the verifier. In bytewise filename order, each ASCII
line contains the lowercase SHA-256 hex of the exact file bytes, two spaces, its base filename and
LF. The expected value is the lowercase SHA-256 hex of those twelve lines. Computing it from
untrusted files at replay time would defeat the check.

From the checkout root, set `PAIR_DIR` and `PAIR_SHA256` to those trusted inputs and run the command
below.

```sh
python3 -I -B dev/scripts/mtc/run.py \
  --revision "$(git rev-parse --verify HEAD)" \
  --input "$PAIR_DIR" --expected "$PAIR_SHA256" --toolchain 1.99.0
```

The driver checks the full commit ID, driver and Rust module against a fresh Git archive, stages the
checked bytes privately and runs one exact orders test with frozen offline Cargo. It requires a
named pass. A zero-test result fails. Temporary files are removed on exit. The test exercises
ordinary and extended primary delivery, restart and the optional path over compatible TLS 1.2 and
required hybrid TLS 1.3. It checks the supplied evidence and performs no independent MTC proof
verification. Run `python3 -I -B dev/scripts/mtc/test_run.py` for the synthetic driver checks
without a build.

The same approved inputs drive the
[retry fixture](../../certwright/tests/orders/mtc/restart/retry.rs) for each primary representation.
A definitive rejection on the due poll exhausts the original attempt grant. The test checks that no
retry is sent, the charge remains recorded and the original fetch, digest and bytes are preserved.
The caller retains its own acceptance decision.
