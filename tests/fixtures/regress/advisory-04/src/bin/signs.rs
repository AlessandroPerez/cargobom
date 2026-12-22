//! RSA with the private key, and the points of two versions of a curve: 5.0.0 with the AVX-512
//! backend the build asks for, 4.1.2 with the one a nightly compiler turns on.

use curve25519_dalek::{Scalar, constants::ED25519_BASEPOINT_POINT};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};

fn main() {
    let der = std::fs::read("key.der").unwrap();
    let key = RsaPrivateKey::from_pkcs1_der(&der).unwrap();
    let sig = key
        .sign(Pkcs1v15Sign::new::<sha2::Sha256>(), &[1; 32])
        .unwrap();
    let n = sig.len() as u64;
    let p = ED25519_BASEPOINT_POINT * Scalar::from(n);
    let q = curve25519_dalek_4::constants::ED25519_BASEPOINT_POINT
        * (curve25519_dalek_4::Scalar::from(n) * curve25519_dalek_4::Scalar::from(n));
    println!("{:?} {:?}", p.compress(), q.compress());
}
