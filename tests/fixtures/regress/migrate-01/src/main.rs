use std::sync::Arc;

/// Change the program's own code: X25519, in the program itself.
fn agree(theirs: &x25519_dalek::PublicKey) -> [u8; 32] {
    let ours = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    ours.diffie_hellman(theirs).to_bytes()
}

/// The same for encryption with RSA, which is as urgent.
fn wrap(key: &rsa::RsaPublicKey, session: &[u8]) -> Vec<u8> {
    let padding = rsa::Oaep::new::<sha2::Sha256>();
    key.encrypt(&mut rand::thread_rng(), padding, session)
        .unwrap()
}

/// And for a signature, which is not.
fn sign(message: &[u8]) -> ed25519_dalek::Signature {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::generate(&mut rand::thread_rng()).sign(message)
}

/// A later version of hpke has post-quantum KEMs.
fn seal(theirs: &[u8], message: &[u8]) -> Vec<u8> {
    use hpke::{Deserializable, Kem, aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256};
    let theirs = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(theirs).unwrap();
    let (_, sealed) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, X25519HkdfSha256, _>(
        &hpke::OpModeS::Base,
        &theirs,
        b"probe",
        message,
        b"",
        &mut rand_09::rng(),
    )
    .unwrap();
    sealed
}

/// The two providers of rustls: with aws-lc-rs and `prefer-post-quantum` nothing is left to do,
/// ring has no post-quantum group.
fn connect(ring: bool, name: &str) -> rustls::ClientConnection {
    let provider = if ring {
        rustls::crypto::ring::default_provider()
    } else {
        rustls::crypto::aws_lc_rs::default_provider()
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(name.to_string()).unwrap();
    rustls::ClientConnection::new(Arc::new(config), name).unwrap()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let theirs = x25519_dalek::PublicKey::from([args.len() as u8 + 8; 32]);
    println!("{:x?}", agree(&theirs));
    println!("{:x?}", seal(theirs.as_bytes(), b"m"));
    println!("{:?}", sign(args[0].as_bytes()));
    let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    println!("{:x?}", wrap(&key.to_public_key(), b"session"));
    println!("{}", connect(args.len() > 1, "localhost").wants_write());
}
