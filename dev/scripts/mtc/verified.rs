//! Repository-only replay of one externally verified MTC draft 09 issuance.
//! The caller authenticates the complete input set and verifies the CSR, proofs, trust,
//! consistency, names and validity. This test checks their bindings across ACME and restart.

use std::{fs::File, io::Read, path::PathBuf, time::Duration};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use certwright::{
    AwsLcCrypto, CertificateProperties, CheckedCsr, CollectionRecord, Crypto, Digest, DnsNames,
    FailureKind, KeyAlgorithm, KeyFingerprint, Limits, MtcIdentity, MtcProof, MtcVerification,
    RecordDialect, RecoveredAlternate, RecoveredPrimary, Relation, TrustAnchorId,
};
use der::{
    Decode, Reader,
    asn1::{AnyRef, BitStringRef},
};

use super::{CERTIFICATE, EXTENDED, LATER, ORDINARY, Pair, at, replay};

// MTC draft 09 §§5.1–5.2 and 8.2.1. The verifier selected entry 66 in log 8 of
// CA 32473.100. The two anchor hints and the group ID have distinct meanings.
const CA: &[u8] = &[0x81, 0xfd, 0x59, 100];
const LOG: u16 = 8;
const INDEX: u64 = 66;
const LANDMARK: &[u8] = &[0x81, 0xfd, 0x59, 100, 1, 8, 42];
const GROUP: &[u8] = &[0x81, 0xfd, 0x59, 100, 2, 8, 42];
const EARLIER: &[u8] = &[0x81, 0xfd, 0x59, 100, 2, 8, 41];
const FOREIGN_GROUP: &[u8] = &[0x81, 0xfd, 0x59, 101, 2, 8, 42];

// The driver stages only the digest-checked regular files in this private directory.
struct Inputs(PathBuf);

impl Inputs {
    fn bytes(&self, name: &str) -> Vec<u8> {
        let path = self.0.join(name);
        let info = path.symlink_metadata().unwrap();
        assert!(info.is_file() && (1..=65_536).contains(&info.len()));
        let mut bytes = Vec::new();
        File::open(path)
            .unwrap()
            .take(65_537)
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(u64::try_from(bytes.len()).unwrap(), info.len());
        bytes
    }

    fn text(&self, name: &str) -> String {
        String::from_utf8(self.bytes(name)).unwrap_or_else(|_| panic!("invalid staged text"))
    }

    fn request(&self) -> (CheckedCsr, String) {
        // RFC 8555 §7.4 and RFC 4648 §5. The existing peer checks the actual finalize
        // payload against this same string. Bind it to the checked, original DER first.
        let timeout = Duration::from_secs(30);
        let limits = Limits::new(timeout, timeout).unwrap();
        let names = DnsNames::parse(["leaf.test"], &limits).unwrap();
        let original = self.bytes("request.der");
        let request = CheckedCsr::from_der(&original, &names, &AwsLcCrypto, &limits).unwrap();
        assert!(request.der() == original.as_slice());
        assert_eq!(request.names(), &names);
        assert_eq!(request.digest(), digest(&original));
        let encoded = self.text("csr.base64url");
        let mut buffer = vec![0; encoded.len()];
        assert!(
            Base64UrlUnpadded::encode(request.der(), &mut buffer)
                .unwrap()
                .eq(encoded.as_str())
        );
        assert!(Base64UrlUnpadded::decode(encoded.as_str(), &mut buffer).unwrap() == request.der());

        // RFC 9881 §§2–4 and design §5.4. The verified SPKI is an independent input.
        let spki = self.bytes("leaf.spki");
        assert_eq!(request.public_key().algorithm(), KeyAlgorithm::MlDsa44);
        assert!(request.public_key().spki_der() == spki.as_slice());
        assert_eq!(
            request.fingerprint(),
            KeyFingerprint::from_v1(*digest(&spki).as_bytes())
        );
        (request, encoded)
    }
}

fn digest(bytes: &[u8]) -> Digest {
    AwsLcCrypto.sha256(bytes).unwrap()
}

// MTC draft 09 §6.2. Both AlgorithmIdentifiers are id-alg-mtcProof without parameters.
const ALGORITHM: &[u8] = b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x06\x43";
// Trust Anchor IDs draft 08 §4.1. One id-rdna-trustAnchorID in one RDN, followed by
// the four content octets of this particular issuer's RELATIVE-OID.
const ISSUER_PREFIX: &[u8] =
    b"\x30\x14\x31\x12\x30\x10\x06\x08\x2b\x06\x01\x05\x05\x07\x19\x03\x0d\x04";

fn identity(der: &[u8], expected: &[u8], entry: Digest, request: &CheckedCsr) -> MtcIdentity {
    // RFC 5280 §§4.1.1–4.1.2. Compare the complete TBSCertificate TLV, without
    // re-encoding it. Proof bytes and proof classification are the verifier's domain.
    let tbs = AnyRef::from_der(der)
        .and_then(|cert| {
            cert.sequence(|fields| {
                let contents = fields.tlv_bytes()?;
                assert!(fields.tlv_bytes()? == ALGORITHM);
                let proof = fields.decode::<BitStringRef<'_>>()?;
                assert!(proof.as_bytes().is_some_and(|bytes| !bytes.is_empty()));
                Ok(contents)
            })
        })
        .unwrap();
    assert!(tbs == expected);
    let (issuer, spki) = AnyRef::from_der(tbs)
        .and_then(|contents| {
            contents.sequence(|fields| {
                // This profile uses X.509 v3. MTC draft 09 §6.2 binds the log and index
                // in the serial number and the CA ID in the issuer, independently of hints.
                assert!(fields.tlv_bytes()? == b"\xa0\x03\x02\x01\x02");
                let serial = fields.decode::<u64>()?;
                assert_eq!(serial, (u64::from(LOG) << 48) | INDEX);
                assert!(fields.tlv_bytes()? == ALGORITHM);
                let issuer = fields.tlv_bytes()?.strip_prefix(ISSUER_PREFIX).unwrap();
                let _validity = fields.tlv_bytes()?;
                let _subject = fields.tlv_bytes()?;
                let spki = fields.tlv_bytes()?;
                while !fields.is_finished() {
                    fields.tlv_bytes()?;
                }
                Ok((issuer, spki))
            })
        })
        .unwrap();
    assert!(issuer == CA);
    assert!(spki == request.public_key().spki_der());
    let key = KeyFingerprint::from_v1(*digest(spki).as_bytes());
    assert_eq!(key, request.fingerprint());
    // MTC draft 09 §7.2. The external verifier supplies the reconstructed entry hash,
    // including the entry extensions. Neither certificate digest substitutes for it.
    MtcIdentity::new(issuer, LOG, INDEX, entry, digest(tbs), key).unwrap()
}

fn selects(properties: &CertificateProperties, expected: &[u8], group: &[u8]) -> bool {
    let id = TrustAnchorId::parse(group).unwrap();
    properties
        .trust_anchor_id()
        .is_some_and(|value| value.as_bytes() == expected)
        && properties
            .trust_anchor_groups()
            .any(|pattern| pattern.contains(id))
}

fn check_hints(properties: &CertificateProperties, bytes: &[u8], proof: MtcProof) {
    // MTC draft 09 §§8.1–8.2.1 and Trust Anchor IDs draft 08 §§5.3.1 and 7.
    assert!(properties.as_bytes() == bytes);
    let standalone = proof == MtcProof::Standalone;
    let anchor = if standalone { CA } else { LANDMARK };
    // Both genuine paths advertise the same matching group. The caller must
    // independently require the specific anchor authenticated for this path.
    assert!(selects(properties, anchor, GROUP));
    assert!(!selects(
        properties,
        if standalone { LANDMARK } else { CA },
        GROUP
    ));
    assert!(!selects(properties, anchor, FOREIGN_GROUP));
    assert_eq!(selects(properties, anchor, EARLIER), standalone);
    let mut patterns = properties.trust_anchor_groups();
    let pattern = patterns.next().unwrap();
    assert!(patterns.next().is_none() && properties.opaque_properties().next().is_none());
    let group = TrustAnchorId::parse(GROUP).unwrap();
    // Standalone admits all logs and landmarks. The relative path admits log 8
    // and landmarks from 42 onward. Check every component of this lab profile.
    let mut ranges = pattern.ranges();
    for (i, part) in group.components().enumerate() {
        let range = ranges.next().unwrap();
        let wildcard = standalone && i >= 3;
        let lower = if wildcard { &[0][..] } else { part };
        assert!(range.lower() == lower);
        assert_eq!(range.upper(), (!wildcard && i != 4).then_some(part));
    }
    assert!(ranges.next().is_none());
}

fn recovered<'a>(
    record: &'a CollectionRecord,
    pair: Pair<'_>,
) -> (&'a RecoveredPrimary, &'a RecoveredAlternate) {
    // Design §§8.2–8.3 and 10.1. The first client saw the primary at t=0. Only
    // the separately admitted poll after the 90-second wait supplied the alternate.
    let root = record.primary().unwrap();
    let [other] = record.alternates() else {
        panic!("expected one alternate")
    };
    let [path] = record.paths() else {
        panic!("expected one advertising edge")
    };
    let first = root.artifact();
    let second = other.artifact();
    assert_eq!(record.dialect(), RecordDialect::Mtc09Tai08);
    assert_eq!(record.observed_at(), at(90));
    assert_eq!(first.observed_at, at(0));
    assert_eq!(second.observed_at, at(90));
    assert_eq!(first.fetch.journal(), second.fetch.journal());
    assert_ne!(first.fetch, second.fetch);
    assert_ne!(first.digest, second.digest);
    assert_eq!(other.advertised_by(), first.fetch);
    assert_eq!(path.source_attempt(), first.fetch);
    assert_eq!(path.observed_at(), first.observed_at);
    assert_eq!(path.issuance(), first.issuance);
    assert_eq!(path.collection(), first.collection);
    assert_eq!(path.relations(), &[Relation::OptionalAlternate]);
    assert_eq!(path.url(), other.source());
    assert!(root.source().same_origin(other.source()));
    assert!(root.source().origin_form().eq(CERTIFICATE));
    assert!(other.source().origin_form().eq(LATER));
    assert_eq!(record.target(), Some(first.target));
    assert_ne!(first.target, second.target);
    assert!(root.pem() == pair.primary.as_bytes() && other.pem() == pair.extra.as_bytes());
    for (row, source, pem, media) in [
        (first, root.source(), pair.primary, pair.media),
        (second, other.source(), pair.extra, EXTENDED),
    ] {
        assert_eq!(row.certificate, record.parent());
        assert_eq!(row.issuance, record.budget().issuance());
        assert_eq!(row.collection, record.budget().collection());
        assert_eq!(row.target, digest(source.as_str().as_bytes()));
        assert!(record.targets().contains(&row.target));
        assert_eq!(row.media_type, media);
        assert_eq!(row.size, pem.len());
        assert_eq!(row.digest, digest(pem.as_bytes()));
        assert!(row.acceptance.is_none());
    }
    (root, other)
}

fn changed(bytes: &[u8; 32]) -> [u8; 32] {
    let mut altered = *bytes;
    altered[0] ^= 1;
    altered
}

fn controls(record: &CollectionRecord, primary: &MtcVerification, other: &MtcVerification) {
    // Design §11.4. Change one independently authenticated field at a time.
    let mismatch = Err(FailureKind::BindingMismatch);
    let entry = other.identity().entry_hash();
    let contents = other.identity().contents_digest();
    let key = other.identity().key();
    let wrong_key = KeyFingerprint::from_v1(changed(key.as_bytes()));
    let wrong_entry = Digest::new(changed(entry.as_bytes()));
    let wrong_contents = Digest::new(changed(contents.as_bytes()));
    let foreign = &[0x81, 0xfd, 0x59, 101];
    for claim in [
        MtcIdentity::new(foreign, LOG, INDEX, entry, contents, key),
        MtcIdentity::new(CA, 9, INDEX, entry, contents, key),
        MtcIdentity::new(CA, LOG, 67, entry, contents, key),
        MtcIdentity::new(CA, LOG, INDEX, wrong_entry, contents, key),
        MtcIdentity::new(CA, LOG, INDEX, entry, wrong_contents, key),
        MtcIdentity::new(CA, LOG, INDEX, entry, contents, wrong_key),
    ] {
        let altered = MtcVerification::new(
            other.observed_by(),
            other.digest(),
            other.proof(),
            claim.unwrap(),
        );
        assert_eq!(record.compare_mtc(primary, &altered), mismatch);
    }
    let substitute = |fetch, digest| {
        MtcVerification::new(fetch, digest, other.proof(), other.identity().clone())
    };
    let stale = substitute(primary.observed_by(), other.digest());
    let swapped = substitute(other.observed_by(), primary.digest());
    let wrong_proof = substitute(primary.observed_by(), primary.digest());
    assert_eq!(record.compare_mtc(primary, &stale), mismatch);
    assert_eq!(record.compare_mtc(primary, &swapped), mismatch);
    assert_eq!(record.compare_mtc(&wrong_proof, other), mismatch);
    assert_eq!(record.compare_mtc(primary, other), Ok(()));
}

// TAI-08 §§5.3.1 and 7.3. Only the public hint in a separate control response
// varies. Neither control is a verified representation. The caller must decline
// selection even with unchanged certificate DER, retaining the original primary.
fn inconsistent_hints(pair: Pair<'_>, relative: &[u8], landmark: &[u8], standalone: &[u8]) {
    let mut buffer = [0; 64];
    let genuine = Base64::encode(relative, &mut buffer).unwrap();
    assert_eq!(pair.extra.matches(genuine).count(), 1);
    for wrong_anchor in [true, false] {
        let mut changed = relative.to_vec();
        if wrong_anchor {
            // The first list element in this profile is the anchor for landmark 42.
            let property = changed.get_mut(6..13).unwrap();
            assert!(property == LANDMARK);
            *property.last_mut().unwrap() = 41;
        } else {
            // Change the single-log group range from 8 to 9, retaining landmark 42.
            let [.., low, high, 42, 0x80] = changed.as_mut_slice() else {
                panic!("unexpected group layout")
            };
            assert_eq!((*low, *high), (8, 8));
            *low = 9;
            *high = 9;
        }
        let extra =
            pair.extra
                .replacen(genuine, Base64::encode(&changed, &mut [0; 64]).unwrap(), 1);
        let control = Pair {
            extra: &extra,
            ..pair
        };
        replay(control, true, |record| {
            let (primary, alternate) = recovered(record, control);
            assert!(alternate.certificates().eq([landmark]));
            let properties = alternate.properties().unwrap();
            assert!(properties.as_bytes() == changed);
            assert_eq!(
                properties.trust_anchor_id().unwrap().as_bytes() == LANDMARK,
                !wrong_anchor
            );
            assert_eq!(
                properties
                    .trust_anchor_groups()
                    .next()
                    .unwrap()
                    .contains(TrustAnchorId::parse(GROUP).unwrap()),
                wrong_anchor
            );
            assert!(!selects(properties, LANDMARK, GROUP));
            assert!(primary.certificates().eq([standalone]));
            assert!(primary.pem() == pair.primary.as_bytes());
            assert_eq!(primary.artifact().digest, digest(pair.primary.as_bytes()));
        });
    }
}

#[test]
fn paired_primary_and_landmark_survive_authenticated_restart() {
    let inputs = Inputs(PathBuf::from(std::env::var_os("CERTWRIGHT_PAIR").unwrap()));
    let (request, encoded) = inputs.request();
    let entry = Digest::new(inputs.bytes("entry.hash").as_slice().try_into().unwrap());
    let tbs = inputs.bytes("tbs.der");
    let standalone = inputs.bytes("standalone.der");
    let landmark = inputs.bytes("landmark.der");
    assert!(standalone != landmark);
    let first = identity(&standalone, &tbs, entry, &request);
    let second = identity(&landmark, &tbs, entry, &request);
    assert_eq!(first, second);
    let full = inputs.bytes("standalone.props");
    let relative = inputs.bytes("landmark.props");
    let extra = inputs.text("cert_66_1.pem");
    for (media, file) in [(ORDINARY, "standalone.pem"), (EXTENDED, "cert_66_0.pem")] {
        let primary = inputs.text(file);
        let pair = Pair {
            csr: &encoded,
            media,
            primary: &primary,
            extra: &extra,
        };
        inconsistent_hints(pair, &relative, &landmark, &standalone);
        let check_primary = |root: &RecoveredPrimary| {
            assert!(root.certificates().eq([standalone.as_slice()]));
            if media == EXTENDED {
                check_hints(root.properties().unwrap(), &full, MtcProof::Standalone);
            } else {
                assert!(root.properties().is_none());
            }
        };
        // Approve only the independently verified standalone input for this fallback.
        super::retry::with_pair(super::retry::Case::NoAttempts, pair, |root| {
            check_primary(root);
            Some(first.clone())
        });
        replay(pair, true, |after| {
            assert_eq!(after.parent().revision(), 3);
            let (root, other) = recovered(after, pair);
            check_primary(root);
            assert!(other.certificates().eq([landmark.as_slice()]));
            check_hints(
                other.properties().unwrap(),
                &relative,
                MtcProof::LandmarkRelative,
            );
            // Proof classes come from the authenticated input roles, never from PEM hints.
            let verified = MtcVerification::new(
                root.artifact().fetch,
                digest(primary.as_bytes()),
                MtcProof::Standalone,
                first.clone(),
            );
            let alternate = MtcVerification::new(
                other.artifact().fetch,
                digest(extra.as_bytes()),
                MtcProof::LandmarkRelative,
                second.clone(),
            );
            assert_eq!(after.compare_mtc(&verified, &alternate), Ok(()));
            controls(after, &verified, &alternate);
        });
    }
}
