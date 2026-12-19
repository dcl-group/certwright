//! PKCS #10 signature syntax only. Proof of possession belongs to the caller.

use der::{
    Decode, Reader, Tag,
    asn1::{AnyRef, ObjectIdentifier, UintRef},
};

use crate::KeyAlgorithm;

use super::CsrError;

// RFC 5758 §3.2. The OID selects the hash independently of the named EC curve.
const ECDSA_SHA2: [ObjectIdentifier; 4] = [
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.1"),
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4"),
];

// RFC 9881 §§2–3. Each parameter set has its own signature OID.
const ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
const ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

pub(super) fn check(
    key: KeyAlgorithm,
    algorithm: ObjectIdentifier,
    signature: &[u8],
) -> Result<(), CsrError> {
    let valid = match key {
        // RFC 5480 §2.1.1 and design §5.4. Check positive integers of the curve's width.
        KeyAlgorithm::P256 => ECDSA_SHA2.contains(&algorithm) && ecdsa(signature, 32).is_ok(),
        KeyAlgorithm::P384 => ECDSA_SHA2.contains(&algorithm) && ecdsa(signature, 48).is_ok(),
        // RFC 9881 Appendix B, Table 2. Raw octets directly in the BIT STRING.
        KeyAlgorithm::MlDsa44 => algorithm == ML_DSA_44 && signature.len() == 2_420,
        KeyAlgorithm::MlDsa65 => algorithm == ML_DSA_65 && signature.len() == 3_309,
        KeyAlgorithm::MlDsa87 => algorithm == ML_DSA_87 && signature.len() == 4_627,
    };
    if valid {
        Ok(())
    } else {
        Err(CsrError::InvalidSignature)
    }
}

// RFC 3279 §2.2.3. Require exactly two minimally encoded integers, including any
// necessary sign octet. The caller verifies the pair against the signed request info.
fn ecdsa(signature: &[u8], width: usize) -> der::Result<()> {
    AnyRef::from_der(signature)?.sequence(|pair| {
        for _ in 0..2 {
            let value = pair.decode::<UintRef<'_>>()?;
            if value.as_bytes() == [0] || value.as_bytes().len() > width {
                return Err(Tag::Integer.value_error().into());
            }
        }
        Ok(())
    })
}
