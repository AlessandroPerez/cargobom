//! RSA with the public key alone, and a curve's points without the AVX-512 backend.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::{EdwardsPoint, Scalar};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::{Pkcs1v15Sign, RsaPublicKey};

fn main() {
    let der = std::fs::read("key.der").unwrap();
    let sig = std::fs::read("sig").unwrap();
    let key = RsaPublicKey::from_pkcs1_der(&der).unwrap();
    let ok = key.verify(Pkcs1v15Sign::new::<sha2::Sha256>(), &[1; 32], &sig);
    let p: EdwardsPoint = ED25519_BASEPOINT_POINT * Scalar::from(sig.len() as u64);
    println!("{} {:?}", ok.is_ok(), p.compress());
}
