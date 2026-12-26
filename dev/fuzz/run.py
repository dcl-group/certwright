"""Build the isolated targets and run reproducible, offline libFuzzer campaigns."""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parents[1] / "docs" / "vectors"
TARGETS = (
    "url", "json", "link", "retry", "framing", "account",
    "csr", "order", "chain", "ari", "replacement", "path",
    "properties", "extended",
)
ENV = {
    **os.environ,
    "CARGO_NET_OFFLINE": "true",
    "ASAN_OPTIONS": "quarantine_size_mb=32",
}
SEED = 19012


def framing_contexts():
    """RFC 9110 §§8.6, 9.3 and 10.2.3, RFC 9112 §6.3 and design §§4.4–4.5."""
    for method in (b"G", b"H"):
        for size in (65535, 65536, 65537):
            yield method + b"200\0L" + str(size).encode() + b"\0W17"
        for status in (b"200", b"204", b"304", b"429", b"503"):
            tag = method + status + b"\0"
            for fields in (
                b"",
                b"L 007\t",
                b"T\tChUnKeD ",
                b"L18446744073709551616",
                b"L2\0L02",
                b"L2\0L3",
                b"L1\0Tchunked",
                b"Tchunked\0L1",
            ):
                yield tag + b"W17\0" + fields
            if status in (b"429", b"503"):
                for fields in (
                    b"L0, 00",
                    b"L18446744073709551616,018446744073709551616",
                    b"L1, 01, 2",
                    b"L1,",
                    b"L+2",
                    b"RDate\0L1\0L2",
                    b"Tchunked\0Tchunked",
                    b"Tgzip, chunked",
                    b"Aclose, UpGrAdE",
                ):
                    yield tag + b"W17\0" + fields
                for advice in (
                    b"",
                    b"W0",
                    b"W-1",
                    b"W7\0W7",
                    b"W18446744073709551616",
                    b"DThu, 17 Dec 2026 23:59:50 GMT\0WFri, 18 Dec 2026 00:01:00 GMT",
                ):
                    yield tag + b"L1,1\0" + advice


def document_contexts():
    """RFC 8555 §§6.6, 6.7.1 and 7.1.1, RFC 7807 §3.1, design §§3.2 and 6.1."""
    directory = {
        "newNonce": "https://ca.example/n",
        "newOrder": "https://ca.example/o",
        "newAccount": "https://ca.example/a",
        "revokeCert": "https://ca.example/r",
        "renewalInfo": "https://ca.example/ari/",
        "keyChange": "https://other.example/k",
        "newAuthz": "https://other.example/z",
        "extension": [3],
        "meta": {
            "termsOfService": "https://ca.example/terms",
            "website": "inert",
            "caaIdentities": ["Ca.Example", "authority.example"],
            "externalAccountRequired": True,
            "profiles": {"b": "legacy", "a": "data:,"},
            "extra": False,
        },
    }
    identifier = {"type": "dns", "value": "BAD name!"}
    sub = {
        "type": "urn:ietf:params:acme:error:rateLimited",
        "title": "Title",
        "status": 429,
        "detail": "Description",
        "instance": "opaque",
        "identifier": identifier,
    }
    for obj in (
        directory,
        directory | {"renewalInfo": "https://ca.example/ari?a"},
        {"type": "urn:test", "subproblems": [sub, {"type": "urn:x"}]},
        {"type": "urn:test", "identifier": identifier},
        {"type": sub["type"], "status": 400},
        {
            "type": sub["type"],
            "title": "Title",
            "detail": "Detail",
            "instance": "/opaque",
        },
        {"type": "urn:test", "subproblems": [sub | {"subproblems": []}]},
        {
            "type": "urn:test",
            "subproblems": [sub | {"identifier": {"value": "missing"}}],
        },
    ):
        yield json.dumps(obj, separators=(",", ":")).encode()
    for count in (63, 64, 65):
        yield json.dumps({"type": "urn:p", "subproblems": [sub] * count}).encode()


def delay_contexts():
    """RFC 9110 §§5.6.7 and 10.2.3 at 2026-12-18T00:00:00Z, design §4.4."""
    epoch = b"Thu, 01 Jan 1970 00:00:00 GMT"
    last = b"Fri, 31 Dec 9999 23:59:59 GMT"
    for value in (
        b"",
        b" 000\t",
        b"251604748799",
        b"251604748800",
        b"18446744073709551616",
        b"18446744073709551616x",
        b"Mon, 01 Jan 1900 00:00:00 GMT",
        b"Tue, 29 Feb 2000 23:59:59 GMT",
        b"Friday, 18-Dec-76 00:00:00 GMT",
        b"Saturday, 18-Dec-76 00:00:01 GMT",
        b"Sunday, 06-Nov-94 08:49:37 GMT",
        b"Sun Nov  6 08:49:37 1994",
        b"Sun Nov 06 08:49:37 1994",
        last,
    ):
        yield b"@0\0" + value
    yield epoch + b"\0" + last
    yield b"@2\0" + b"\0".join([epoch, epoch, last])
    yield b"@2\0" + b"\0".join([last, epoch, b"0", b"1"])


def index_contexts():
    """RFC 8288 §3, RFC 8555 §7.1 and design §4.2, including both precedence orders."""
    matched = b"</directory>; rel=index"
    other = b"</other>; rel=index"
    unsafe = b'<%2e/path>; rel="index help"'
    anchor = b'</directory>; rel="index help"; anchor="/a%2fb"'
    mixed = b'</directory>; rel="up INDEX alternate"'
    yield from (
        b"\0",
        matched,
        other,
        unsafe,
        mixed,
        b'<../directory>; rel="InDeX"; anchor="/certificates/7"',
        b"<https://ca.example:443/directory>; rel=index",
        b"<https://other.example/directory>; rel=index",
        b"<>; rel=index",
        b'</directory>; rel=index; anchor="/other"',
        b'</directory>; rel=index; anchor="/a%2fb"',
        b'</directory>; rel=index; anchor="#part"',
        b'</directory>; rel="index help terms-of-service"',
        b'</directory>; rel="next INDEX help terms-of-service"',
        matched + b"\0<../directory>; rel=index",
        matched + b"\0<x>; rel=index; rel=up",
        matched + b'\0<x>; rel="index',
    )
    for first, last in (
        (other, other),
        (other, b"</second>; rel=index"),
        (other, matched),
        (other, mixed),
        (matched, unsafe),
        (other, unsafe),
        (mixed, unsafe),
        (matched, anchor),
        (mixed, anchor),
    ):
        yield first + b"\0<8>; rel=next\0" + last
        yield last + b"\0<8>; rel=next\0" + first
    for count in (31, 32, 33):
        yield b",".join([matched] * count)


def account_contexts():
    """Design §§6.2 and 10.1, RFC 6068 §2, RFC 3339 §5.6 and RFC 4648 §5."""
    for size in (15, 16, 17):
        yield b"\0".join([b"mailto:ops@unit.example"] * size)
    for size in (2047, 2048, 2049):
        yield b"mailto:".ljust(size - len(b"@unit.example"), b"a") + b"@unit.example"
    yield b"MAILTO:%22ops%2Cteam%22@unit.example"
    yield b"mailto:ops%3Fdev@unit.example"
    yield b"mailto:%C3%A9@%C3%A9.example"

    # RFC 8555 §§7.1.2 and 7.3.2 and design §6.2. These are account representations,
    # independent of the authenticated local projection below.
    for fields in (
        {},
        {"contact": []},
        {
            "orders": "https://ca.example/orders?",
            "contact": ["mailto:ops@unit.example"],
        },
        {
            "contact": [
                "urn:example:inert",
                "mailto:a@unit.example",
                "urn:example:inert",
            ]
        },
        {"orders": "relative"},
        {"orders": None, "status": "deactivated"},
        {"status": "revoked"},
        {"status": "future", "extension": {"v": [True, None]}},
        {"status": "é" * 128},
        {"status": "é" * 128 + "a"},
        {"contact": ["mailto:ops@unit.example"] * 16},
        {"contact": ["mailto:ops@unit.example"] * 17},
    ):
        yield json.dumps({"status": "valid"} | fields, separators=(",", ":")).encode()
    record = {
        "schema": 1,
        "kind": "account",
        "id": "_____________________w",
        "revision": 0,
        "scope": "-_v7-_v7-_v7-_v7-_v7-w",
        "generation": 9,
        "directory": "https://CA.example:443/directory?x=%2f",
        "dialect": "classic",
        "observed_at": "1970-01-01T00:00:00Z",
        "url": "https://CA.example:443/account%41?x=%2F&x=%2f",
        "fingerprint_version": 1,
        "fingerprint": "-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fn5-fk",
        "status": "valid",
    }
    for change in (
        {},
        {"observed_at": "1969-12-31T23:59:59.5000Z"},
        {"orders": "https://ca.example/orders?", "status": "future"},
        {"revision": 1},
        {"dialect": "other"},
        {"status": "é" * 128},
    ):
        yield json.dumps(record | change, separators=(",", ":")).encode()
    for size in (65535, 65536, 65537):
        yield json.dumps(record).encode().ljust(size)


def decode_base64url(text):
    """RFC 4648 §5. Decode only the checked-in public flow inputs."""
    return base64.b64decode(
        text + "=" * (-len(text) % 4), altchars=b"-_", validate=True
    )


def csr_contexts():
    """RFC 2986 §4, RFC 8555 §7.4 and design §4.3. Reuse the public P-384 fixture."""
    source = json.loads((VECTORS / "flow.json").read_bytes())
    payload = json.loads(decode_base64url(source["requests"]["finalize"]["payload"]))
    request = decode_base64url(payload["csr"])
    if hashlib.sha256(request).digest() != decode_base64url(source["csrDigest"]):
        raise SystemExit("Unexpected request fixture digest")
    yield request
    # X.690 §8.19.4. Cover both root transitions and the base-128 width change.
    for number in (39, 40, 79, 80, 119, 120, 127, 128, 1079):
        yield number.to_bytes(2, "big")
    for size in (524287, 524288, 524289):
        yield request.ljust(size, b"\x00")


def order_example():
    """RFC 8555 §§7.1.3 and 7.4. One case-sensitive pair of authorization URLs."""
    name = {"type": "dns", "value": "Unit.Example"}
    return {
        "status": "pending",
        "expires": "2026-12-19T00:00:00Z",
        "identifiers": [name | {"value": "*.unit.example"}, name],
        "authorizations": [
            "https://ca.example/auth?x=%2F",
            "https://ca.example/auth?x=%2f",
        ],
        "finalize": "https://ca.example/finish?",
    }


def order_contexts():
    """RFC 8555 §§7.1.3–7.1.6, 7.4, 7.5 and 8.4 and design §§4.3 and 7.1–7.3."""

    def encode(value):
        return json.dumps(value, separators=(",", ":")).encode()

    order = order_example()
    name = order["identifiers"][1]
    for change in (
        {},
        {"status": "ready", "authorizations": []},
        {"status": "processing", "profile": "Default-Case"},
        {"status": "valid", "certificate": "https://ca.example/cert?"},
        {"status": "invalid", "error": {"type": "urn:example:diagnostic"}},
        {"status": "Future"},
        {"identifiers": [name]},
        {"authorizations": ["https://ca.example/z"] * 2},
        {"finalize": "https://other.example/finish"},
        {"replaces": "unsolicited"},
    ):
        yield encode(order | change)
    for count in (127, 128, 129):
        urls = [f"https://ca.example/z/{index}" for index in range(count)]
        yield encode(order | {"authorizations": urls})

    # RFC 8555 §8.4. Use the literal strings, including non-octet and rejected cases.
    tokens = json.loads((VECTORS / "tokens.json").read_bytes())["cases"]
    dns = {
        "token": tokens[0]["value"],
        "type": "dns-01",
        "url": "https://ca.example/validate?x=%2f",
        "status": "pending",
    }
    other = {"type": "other", "url": "https://ca.example/inert", "status": "pending"}
    auth = {"identifier": name, "status": "pending", "challenges": [other, dns]}
    for case in tokens:
        yield encode(auth | {"challenges": [dns | {"token": case["value"]}]})
    for change in (
        {"wildcard": True},
        {"wildcard": False},
        {"status": "valid", "expires": order["expires"], "challenges": []},
        {"challenges": [other]},
        {"challenges": [dns, dns]},
        {"challenges": [dns, other | {"url": dns["url"]}]},
        {"challenges": [dns | {"status": "processing"}]},
        {"challenges": [dns | {"status": "invalid"}]},
    ):
        yield encode(auth | change)
    for count in (31, 32, 33):
        yield encode(auth | {"challenges": [other] * (count - 1) + [dns]})
    for body in (encode(order), encode(auth)):
        yield b'{"ext":{"a":1,"\\u0061":2},' + body[1:]
        for size in (65535, 65536, 65537):
            yield body.ljust(size)
    for flags in (0, 1, 2, 3, 4, 5, 160, 192, 224):
        yield bytes([flags, flags, 234])


def replacement_contexts():
    """RFC 9773 §§4.1 and 5, RFC 4648 §§3.5 and 5, design §§9.2 and 10.1."""

    def encode(value):
        return json.dumps(value, separators=(",", ":")).encode()

    def identifier(octets):
        return base64.urlsafe_b64encode(octets).decode().rstrip("=")

    order = order_example()
    echo = identifier(bytes([1, 2, 3])) + "." + identifier(b"\0\x80")
    wire = order | {"replaces": echo}
    # The directory, registration and nonce child precede the fourth allocation,
    # the original newOrder POST in this isolated observer.
    provisional = {
        "schema": 1,
        "kind": "provisional_order",
        "id": identifier(bytes([91]) * 16),
        "revision": 6,
        "scope": identifier(bytes([251]) * 16),
        "generation": 9,
        "directory": "https://CA.example:443/directory?x=%2f",
        "dialect": "classic",
        "observed_at": "1969-12-31T23:59:59.5000Z",
        "parent_id": identifier(bytes([90]) * 16),
        "parent_revision": 5,
        "intent": identifier(bytes([7]) * 16),
        "creation_journal": identifier(bytes([3]) * 16),
        "creation_attempt": identifier((4).to_bytes(16, "big")),
        "url": "https://CA.example:443/order?x=%2f&x=%2F",
        "expected_names": ["*.unit.example", "unit.example"],
        "replaces": echo,
    }
    complete = provisional | {
        "kind": "order",
        "revision": 7,
        "status": "ready",
        "authorizations": order["authorizations"],
        "finalize": order["finalize"],
        "not_before": "2026-12-18T00:00:00.500Z",
        "expires": order["expires"],
        "selected_profile": "Default-Case",
    }
    for doc in (wire, provisional, complete):
        body = encode(doc)
        yield body
        yield body.replace(b"AQID.AIA", rb"AQID\u002eAIA")
        yield rb'{"r\u0065places":"AQID.AIA",' + body[1:]
        yield encode({k: v for k, v in doc.items() if k != "replaces"})
        for value in (None, "", "AQID.AIE", "AQID.AIB", "AQID.gA", "AQID.AIA="):
            yield encode(doc | {"replaces": value})
        for size in (65535, 65536, 65537):
            yield body.ljust(size)
    for doc in (provisional, complete):
        # Design §§9.1 and 10.1. The key and signed serial content yield
        # 113, 114 and 115 characters including the separator.
        for key_size, serial_size in ((64, 19), (64, 20), (65, 20)):
            key = identifier(b"\xff" * key_size)
            serial = identifier(b"\0" + b"\x80" * (serial_size - 1))
            yield encode(doc | {"replaces": f"{key}.{serial}"})
        for change in (
            {"parent_revision": 6},
            {"creation_attempt": identifier((5).to_bytes(16, "big"))},
            {"url": "https://CA.example:443/order?x=%2F&x=%2F"},
            {"expected_names": ["unit.example", "unit.example"]},
            {"observed_at": "2026-12-18T00:00:00+00:00"},
        ):
            yield encode(doc | change)
    yield encode(complete | {"status": "valid", "certificate": "https://ca.example/cert?"})
    yield encode(wire | {"identifiers": order["identifiers"][:1], "replaces": "AQID.AIE"})
    for size in (255, 256, 257):
        yield encode(wire | {"replaces": "x" * size})
    for flags in (0, 1, 2, 3, 8, 16, 128, 153, 154, 155):
        yield bytes([flags])


def path_contexts():
    """Design §§8.2–8.3, 10.1 and 14.2, RFC 8259 §§4–7 and RFC 4648 §5."""

    def encode(value):
        return json.dumps(value, separators=(",", ":")).encode()

    path = json.loads((HERE / "seeds/path.json").read_bytes())
    collection = json.loads((HERE / "seeds/collection.json").read_bytes())
    for record in (path, collection):
        body = encode(record)
        yield body
        yield body.replace(b"%2f", rb"%2\u0066")
        yield body.replace(b"00Z", b"00.000Z")
        yield rb'{"sch\u0065ma":1,' + body[1:]
        yield encode(record | {"parent_revision": 5})
        yield encode(record | {"revision": 1 << 64})
        yield encode(record | {"observed_at": "2026-12-18T00:00:00+00:00"})
        for size in (65535, 65536, 65537):
            yield body.ljust(size)
    # Fetch 41 completed the alternate. Fetch 42 published its incoming edge.
    fetch = base64.urlsafe_b64encode(bytes([41]) * 16).decode().rstrip("=")
    yield encode(path | {"source_attempt": fetch})
    yield encode(path | {"url": path["url"].replace("%2f", "%2F")})
    for relations in ([], ["alternate"], ["alternate", "up"], ["up", "alternate", "up"]):
        yield encode(path | {"relations": relations})
    for key in ("edges", "artifacts", "targets"):
        yield encode(collection | {key: collection[key][::-1]})
        yield encode(collection | {key: collection[key][:1]})
    for count in (511, 512, 513):
        yield encode(collection | {"edges": collection["edges"][:1] * count})
    yield encode(collection | {"pending": [{}]})
    yield encode(collection | {"ledger_revision": 11})
    yield encode(collection | {"byte_limit": 131073})
    yield encode(collection).replace(b'"revision":7', rb'"revision":7,"revis\u0069on":7')
    for selector in range(8):
        yield bytes([selector])


def pem(data, eol=b"\n", label=b"CERTIFICATE"):
    """RFC 7468 §§3 and 5.1, Trust Anchor IDs draft 08 §7.3."""
    text = base64.b64encode(data)
    rows = [text[i : i + 64] for i in range(0, len(text), 64)]
    return eol.join(
        [b"-----BEGIN " + label + b"-----", *rows, b"-----END " + label + b"-----", b""]
    )


def chain_contexts():
    """RFC 5280 §4.1, RFC 7468 §§3 and 5.1 and RFC 8555 §9.1 with erratum 5983."""
    source = json.loads((VECTORS / "flow.json").read_bytes())
    leaf = decode_base64url(source["leafDer"])
    issuer = decode_base64url(source["issuerDer"])
    for der in (leaf, issuer, leaf[:-1], leaf + b"\0", leaf + issuer, b"\x30\x80\0\0"):
        yield der
        yield pem(der)
    first = pem(leaf)
    for eol in (b"\r", b"\n", b"\r\n"):
        for gap in (b"", eol, eol * 2, b" " + eol):
            yield first + gap + pem(issuer, eol)
    yield first[:-1]
    yield first.replace(b"CERTIFICATE", b"CERTIFICATE REQUEST")
    for count in (15, 16, 17):
        yield first * count
    for size in (65535, 65536, 65537):
        yield first.ljust(size, b"\0")


def vector(data):
    """Trust Anchor IDs draft 08 §§7–7.2. The length excludes the uint16 itself."""
    return len(data).to_bytes(2, "big") + data


def property_contexts():
    """Trust Anchor IDs draft 08 §§4, 5.3.1 and 7–7.2, design §§4.3 and 11.3."""
    cases = json.loads((VECTORS / "properties.json").read_bytes())["cases"]
    for case in cases:
        yield bytes.fromhex(case["hex"])
    # MTC draft 09 §8.2.1, examples from docs/vectors/boundaries.mjs.
    yield bytes.fromhex("00080000000481fd5964")
    yield bytes.fromhex("000b0000000781fd596401082a")
    for count in (255, 256, 257):
        fields = (k.to_bytes(2, "big") + b"\0\0" for k in range(2, count + 2))
        yield vector(b"".join(fields))
        yield vector(b"\0\x01" + vector(vector(b"\x02\0\x80" * count)))
    # One maximum-width pattern, then many complete pairs near the outer length limit.
    for patterns in (
        b"\xff" + b"\xff" * 253 + b"\x7f\x80",
        (b"\xfe" + b"\0\x80" * 127) * 256,
        b"\x04\x81\x00\x81\x00\x02\x00\x80",
    ):
        yield vector(b"\0\x01" + vector(vector(patterns)))
    for size in (65536, 65537, 65538):
        # A reserved property fills the vector. The last case has a trailing byte.
        data = b"\xff" * (min(size, 65537) - 6)
        yield vector(b"\0\x02" + vector(data)).ljust(size, b"\0")


def extended_contexts(inputs):
    """MTC draft 09 §9.2, Trust Anchor IDs draft 08 §7.3, RFC 7468 §3, design §8.1."""
    source = json.loads((VECTORS / "flow.json").read_bytes())
    leaf = pem(decode_base64url(source["leafDer"]))
    issuer = pem(decode_base64url(source["issuerDer"]))
    label = b"CERTIFICATE PROPERTIES"
    prefix = pem(b"\0\0", label=label)
    # Reach both the binary and the PEM reader with the same original property bytes.
    for data in inputs:
        if len(data) <= 47000:
            yield data
            yield pem(data, label=label) + leaf
    for body in (
        leaf,
        prefix,
        prefix + prefix + leaf,
        prefix + leaf + prefix + issuer,
        prefix + leaf[:-1],
        prefix.replace(b"AAA=", b"AAB=") + leaf,
        prefix.replace(b"AAA=", b"AAE=") + leaf,
        prefix.replace(label, b"PRIVATE KEY") + leaf,
        prefix + leaf + b"comment\n",
    ):
        yield body
    for eol in (b"\n", b"\r", b"\r\n"):
        for gap in (b"", b"\n", b" \n"):
            yield (prefix + gap + leaf + issuer).replace(b"\n", eol)
            yield (prefix + leaf + gap + issuer).replace(b"\n", eol)
    for count in (15, 16, 17):
        yield prefix + leaf * count
    # Preserve the decoded bytes on both sides of the 64 KiB scripted body cap.
    large = vector(b"\0\x02" + vector(b"\xff" * 47500))
    wire = pem(large, label=label) + leaf
    for size in (65535, 65536, 65537):
        resized = wire.replace(b"\n", b"\r\n", size - len(wire))
        if len(resized) != size:
            raise SystemExit("Extended PEM boundary does not fit the fixture")
        yield resized


def ari_contexts():
    """RFC 9773 §§4.1–4.2 and Appendix A, RFC 5280 §§4.1–4.2, design §§4.3 and 9.1."""
    sample = json.loads((VECTORS / "classic.json").read_bytes())["ari"]
    der = decode_base64url(sample["certificateDer"])
    flow = json.loads((VECTORS / "flow.json").read_bytes())
    yield from (der, der[:-1], der + b"\0", der * 2)
    for name in ("predecessorDer", "leafDer", "issuerDer"):
        yield decode_base64url(flow[name])
    # Keep Appendix A's enclosing lengths intact with two equal keyIdentifier fields.
    yield der[:220] + (b"\x80\x09" + bytes(9)) * 2 + der[242:]
    # RFC 5280 Appendix A.2. Optional issuer with serial, including a bad Name.
    issuer = b"\xa1\x09\x82\x07ca.test"
    yield der[:220] + b"\x80\x06sample" + issuer + b"\x82\x01\x01" + der[242:]
    for name in (b"\x30\x00", b"\x05\x00"):
        fields = b"\x80\x0b" + bytes(11) + b"\xa1\x04\xa4\x02" + name + b"\x82\x01\x01"
        yield der[:220] + fields + der[242:]
    for serial in (bytes(5), b"\x80" * 5, b"\x00\x01\x02\x03\x04"):
        yield der[:14] + serial + der[19:]
    for size in (1048575, 1048576, 1048577):
        yield der.ljust(size, b"\0")
    for selector in (0, 62, 63, 128, 191):
        yield bytes((selector, 139, 255))

    start = "2025-01-02T04:00:00Z"
    end = "2025-01-03T04:00:00Z"
    window = {"start": start, "end": end}
    doc = {"suggestedWindow": window}
    for change in (
        {"explanationURL": "https://acme.example.com/docs/ari"},
        {"explanationURL": "https://ca.example/\0"},
        {"explanationURL": None},
        {"suggestedWindow": window | {"end": start}},
        {"suggestedWindow": window | {"start": end, "end": start}},
        {"suggestedWindow": window | {"start": "2025-01-02t00:00:00.01-04:00"}},
        {"suggestedWindow": [start, end]},
        {"suggestedWindow": window | {"start": None}},
    ):
        yield json.dumps(doc | change, separators=(",", ":")).encode()
    body = json.dumps(doc, separators=(",", ":")).encode()
    yield body
    yield rb'{"x":[{"k":true,"\u006b":0}],' + body[1:]
    yield body[:-2] + rb',"\u0065nd":"2025-01-03T04:00:00Z"}}'
    yield b'{"x":"\xff",' + body[1:]
    for size in (8191, 8192, 8193):
        yield json.dumps(doc | {"explanationURL": "a" * size}).encode()
    for size in (65535, 65536, 65537):
        yield body.ljust(size)


def seeds():
    """Combine the independent HTTP cases with synthetic structural boundaries."""
    http = json.loads((VECTORS / "http.json").read_bytes())
    base = b"https://ca.example/"
    directory = (
        b'{"newNonce":"https://ca.example/n","newAccount":"https://ca.example/a",'
    )
    directory += b'"newOrder":"https://ca.example/o"'
    batches = {
        "csr": list(csr_contexts()),
        "order": list(order_contexts()),
        "chain": list(chain_contexts()),
        "ari": list(ari_contexts()),
        "replacement": list(replacement_contexts()),
        "path": list(path_contexts()),
        "account": list(account_contexts()),
        "url": [
            b"../a?x=%2f&x=%2F&y=",
            b"?",
            b"/%2e.",
            b"//a@other.example/",
            # RFC 3986 §5.2.2, RFC 9110 §4.3.1 and design §4.2.
            b"hTTps://Ca.Example:0443/d/e//f?x=%2F&x=%2f",
            b"//other.example?q",
            b"//ca.example:444/a",
            b"//localhost/a",
            b"//127.0.0.1/a",
            b"/a//b?x=",
            b"q?x=?b",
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
        "link": [
            b"\0".join(v.encode() for v in case["fields"]) for case in http["links"]
        ],
        "retry": [
            b"\0".join(v.encode() for v in [case.get("date", ""), *case["fields"]])
            for case in http["retry"]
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
            # RFC 8555 §6.5.1 and RFC 4648 §3.5. Include both canonical tails.
            b"N\tAA  ",
            b"NAB",
            b"N-_8",
            b"N-_9",
            b"NAA\0NAA",
            b"G503\0W17\0NAQ",
            *(b"N" + b"A" * length for length in (511, 512, 513)),
        ],
    }
    batches["framing"].extend(framing_contexts())
    batches["link"].extend(index_contexts())
    batches["retry"].extend(delay_contexts())
    batches["json"].extend(document_contexts())
    for n in (511, 512, 513, 8191, 8192, 8193):
        batches["url"].append(base.ljust(n, b"a"))
    for n in (65535, 65536, 65537):
        batches["json"].append((directory + b"}").ljust(n))
        batches["framing"].append(b"X" * n)
    for n in (31, 32, 33):
        batches["json"].append(
            directory + b',"x":' + b"[" * (n - 1) + b"]" * (n - 1) + b"}"
        )
        batches["link"].append(b",".join([b"<b>; rel=alternate"] * n))
    for n in (255, 256, 257):
        batches["framing"].append(b"\0".join([b"Xv"] * (n - 1)))
    batches["properties"] = list(property_contexts())
    batches["extended"] = list(extended_contexts(batches["properties"]))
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
    return subprocess.check_output(
        args, cwd=HERE, env=ENV, text=True, timeout=60
    ).strip()


def campaign(executable, root, name, inputs, seconds):
    work = root / name
    work.mkdir()
    digest = seed_directory(work / "corpus", inputs)
    cap = {"ari": 1048577, "csr": 524289, "url": 8193, "properties": 65538}.get(name, 65537)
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
        raise SystemExit(
            f"{name} failed or stopped early. Inspect {log} and minimize the saved input."
        )
    print(
        f"{name} passed {completed[1]} executions in {completed[2]} seconds, peak RSS {peak[1]} MiB"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS)
    parser.add_argument(
        "--seconds", type=int, default=60, help="Seconds per target (at least 60)"
    )
    parser.add_argument("--toolchain", default="nightly")
    args = parser.parse_args()
    if args.seconds < 60:
        parser.error("use at least 60 seconds per target")
    toolchain = "+" + args.toolchain
    build = HERE / "target" / "instrumented"
    build.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="run-", dir=build.parent))
    compiler = output("rustc", toolchain, "-Vv")
    host = next(
        line.split()[1] for line in compiler.splitlines() if line.startswith("host:")
    )
    print(
        f"{compiler}\n{output('cargo', toolchain, 'fuzz', '--version')}\nSeed {SEED}, results {root}"
    )
    lock = (HERE / "Cargo.lock").read_bytes()
    output("cargo", toolchain, "metadata", "--frozen", "--format-version=1")
    subprocess.run(
        [
            "cargo",
            toolchain,
            "fuzz",
            "build",
            "--fuzz-dir",
            HERE,
            "--target-dir",
            build,
        ],
        cwd=HERE.parent,
        env=ENV,
        check=True,
        timeout=900,
    )
    if (HERE / "Cargo.lock").read_bytes() != lock:
        raise SystemExit("Fuzz build changed the reviewed lockfile")
    corpora = seeds()
    if set(corpora) != set(TARGETS):
        raise SystemExit("Incomplete parser selection")
    for name, inputs in corpora.items():
        if args.target is None or args.target == name:
            campaign(build / host / "release" / name, root, name, inputs, args.seconds)


if __name__ == "__main__":
    main()
