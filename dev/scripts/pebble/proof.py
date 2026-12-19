"""Generate ephemeral DNS requests and independently verify the isolated Pebble results."""

import base64
import hashlib
import os
import re
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path

# RFC 8555 §7.4 and design §15. Only reserved example names are accepted.
CASES = {
    1: (14000, ["ordinary.certwright.example"]),
    2: (14001, ["*.wild.certwright.example"]),
    3: (14000, ["both.certwright.example", "*.both.certwright.example"]),
    5: (14002, ["reuse.certwright.example"]),
    6: (14002, ["reuse.certwright.example"]),
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def openssl(*args, data=b""):
    """Never include key material, identifiers or lower-level messages in diagnostics."""
    result = subprocess.run(
        ["openssl", *args],
        input=data,
        capture_output=True,
        check=False,
        timeout=20,
        env={"PATH": os.environ["PATH"], "LC_ALL": "C", "OPENSSL_CONF": os.devnull},
    )
    require(result.returncode == 0, f"Local OpenSSL {args[0]} failed")
    return result.stdout, result.stderr


def requests():
    """Only public DER leaves the generator. Each proof of possession uses a distinct leaf."""
    inputs = {}
    public = {}
    for case, (_, names) in CASES.items():
        key, _ = openssl(
            "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1"
        )
        spki, _ = openssl("pkey", "-pubout", "-outform", "DER", data=key)
        require(spki not in public.values(), "Repeated fixture key")
        request, _ = openssl(
            "req",
            "-config",
            os.devnull,
            "-new",
            "-key",
            "/dev/stdin",
            "-batch",
            "-sha256",
            "-subj",
            "/CN=" + names[0],
            "-outform",
            "DER",
            "-addext",
            "subjectAltName=" + ",".join("DNS:" + n for n in names),
            data=key,
        )
        del key
        out, err = openssl(
            "req",
            "-config",
            os.devnull,
            "-inform",
            "DER",
            "-noout",
            "-verify",
            data=request,
        )
        require(
            b"self-signature verify OK" in out + err, "CSR signature did not verify"
        )
        public[case] = spki
        inputs[f"requests/{case}.der"] = request
    return inputs, public


def inspect(case, port, names, evidence, key):
    """RFC 5280 §6. The root comes only from the management service pinned separately."""
    chain = evidence[f"{case}.pem"]
    blocks = re.findall(
        rb"-----BEGIN CERTIFICATE-----\r?\n([a-zA-Z0-9+/=\r\n]+)-----END CERTIFICATE-----",
        chain,
    )
    require(len(blocks) == 2, "Unexpected chain size")
    for index, block in enumerate(blocks):
        der = base64.b64decode(b"".join(block.splitlines()), validate=True)
        require(der == evidence[f"{case}-{index}.der"], "Decoded certificate mismatch")
    leaf = evidence[f"{case}-0.der"]
    public, _ = openssl("x509", "-inform", "DER", "-noout", "-pubkey", data=leaf)
    observed, _ = openssl("pkey", "-pubin", "-outform", "DER", data=public)
    require(observed == key, "The leaf public key does not match the request")
    output, _ = openssl(
        "x509", "-inform", "DER", "-noout", "-ext", "subjectAltName", data=leaf
    )
    sans = [
        s.strip() for s in " ".join(output.decode("ascii").splitlines()[1:]).split(",")
    ]
    require(
        sorted(sans) == sorted("DNS:" + n for n in names),
        "The complete SAN set differs",
    )
    with tempfile.TemporaryDirectory() as work:
        root, intermediate, end = [
            Path(work) / f"{s}.pem" for s in ("root", "issuer", "leaf")
        ]
        root.write_bytes(evidence[f"root-{port}.pem"])
        intermediate.write_bytes(
            openssl("x509", "-inform", "DER", data=evidence[f"{case}-1.der"])[0]
        )
        end.write_bytes(openssl("x509", "-inform", "DER", data=leaf)[0])
        for dns in names:
            openssl(
                "verify",
                "-no-CAfile",
                "-no-CApath",
                "-no-CAstore",
                "-trusted",
                root,
                "-untrusted",
                intermediate,
                "-purpose",
                "sslserver",
                "-verify_hostname",
                dns.replace("*.", "leaf."),
                end,
            )


def certificate_fields(leaf):
    """Derive RFC 9773 §4.1 spelling independently of the requesting client."""
    output, _ = openssl(
        "x509",
        "-inform",
        "DER",
        "-noout",
        "-serial",
        "-dateopt",
        "iso_8601",
        "-dates",
        "-ext",
        "authorityKeyIdentifier",
        data=leaf,
    )
    fields = re.fullmatch(
        rb"serial=([0-9A-Fa-f]{1,16})\nnotBefore=([0-9 :T-]{19}Z)\n"
        rb"notAfter=([0-9 :T-]{19}Z)\nX509v3 Authority Key Identifier:\s*"
        rb"(?:keyid:)?((?:[0-9A-Fa-f]{2}:){19}[0-9A-Fa-f]{2})\s*",
        output,
    )
    # Pebble v2.10.3 ca/ca.go makeSerial and makeSubjectKeyID. This test issuer
    # uses positive int63 serials and 20-octet identifiers. No generic X.509 parser.
    require(fields, "Unexpected test certificate fields")
    serial = int(fields[1], 16)
    require(0 < serial < 2**63, "Unexpected test serial")
    start, end = (
        int(datetime.fromisoformat(field.decode("ascii")).timestamp())
        for field in (fields[2], fields[3])
    )
    # ca/ca.go newCertificate and the configured default profile include both ends.
    require(end - start + 1 == 7776000, "Unexpected default validity")
    aki = bytes.fromhex(fields[4].decode("ascii").replace(":", ""))
    # OpenSSL prints the unsigned magnitude. ASN.1 INTEGER includes a sign octet
    # when its highest bit is set (RFC 5280 §4.1.2.2, RFC 9773 §4.1).
    content = serial.to_bytes((serial.bit_length() + 8) // 8, "big")
    identifier = ".".join(
        base64.urlsafe_b64encode(part).rstrip(b"=").decode("ascii")
        for part in (aki, content)
    )
    return {"serial": serial, "identifier": identifier, "expires": end}


def approve(case, evidence, public):
    """Release one decision only after checking the exact local issue and reserved key."""
    require(case in (5, 6), "Unexpected approval request")
    port, names = CASES[case]
    inspect(case, port, names, evidence, public[case])
    leaf = evidence[f"{case}-0.der"]
    return {
        "case": case,
        "leaf": list(hashlib.sha256(leaf).digest()),
        "chain": list(hashlib.sha256(evidence[f"{case}.pem"]).digest()),
        "root": list(hashlib.sha256(evidence[f"root-{port}.pem"]).digest()),
        **certificate_fields(leaf),
    }


def check_rejections(evidence, public):
    """Design §15.1 PATH. Use only inputs from the five successful local verifications."""

    def reject(expected, case, identifiers, key, bundle):
        try:
            inspect(case, CASES[case][0], identifiers, bundle, key)
        except RuntimeError as err:
            require(str(err) == expected, "Unexpected certificate control failure")
        else:
            raise RuntimeError("Accepted mismatched certificate evidence")

    # A reused authorization and an identical DNS name still require the selected leaf key.
    reject(
        "The leaf public key does not match the request",
        5,
        CASES[6][1],
        public[6],
        evidence,
    )
    reject(
        "The complete SAN set differs",
        3,
        CASES[3][1][:1],
        public[3],
        evidence,
    )
    swapped = {
        **evidence,
        "1-0.der": evidence["1-1.der"],
        "1-1.der": evidence["1-0.der"],
    }
    reject("Decoded certificate mismatch", 1, CASES[1][1], public[1], swapped)
    # Both chains already validated. Change just the anchor to another private test issuer.
    foreign = {**evidence, "root-14001.pem": evidence["root-14000.pem"]}
    reject("Local OpenSSL verify failed", 2, CASES[2][1], public[2], foreign)
    print(
        "Rejected a different leaf key, incomplete SAN set, reversed DER and foreign root."
    )


def verify(evidence, public):
    names = {f"root-{port}.pem" for port, _ in CASES.values()}
    names.update(
        f"{case}{suffix}" for case in CASES for suffix in (".pem", "-0.der", "-1.der")
    )
    require(evidence.keys() == names, "Missing or unexpected fixture output")
    for case, (port, identifiers) in CASES.items():
        inspect(case, port, identifiers, evidence, public[case])
    check_rejections(evidence, public)
    print(
        "Verified five chains, exact ordered DER, independent anchors, TLS server purpose, validity, six SAN entries and five distinct CSR keys."
    )
