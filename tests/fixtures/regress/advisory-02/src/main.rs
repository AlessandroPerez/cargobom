//! Real advisories on the versions they are of: one whose function is reached through a crate
//! that is no crypto crate, one whose function is not, one that names none.
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use cookie::{Cookie, CookieJar, Key};
use ed25519_dalek::{Signer, SigningKey};

fn seal(k: &[u8; 32], n: &[u8; 12], m: &[u8]) -> Option<Vec<u8>> {
    Aes256Gcm::new(k.into()).encrypt(n.into(), m).ok()
}

fn login(key: &Key, user: String) -> CookieJar {
    let mut jar = CookieJar::new();
    jar.private_mut(key).add(Cookie::new("user", user));
    jar
}

paste::paste! {
    fn [<sign_ message>](k: &SigningKey, m: &[u8]) -> [u8; 64] {
        k.sign(m).to_bytes()
    }
}

fn main() {
    println!("{:?}", seal(&[1; 32], &[2; 12], b"message"));
    println!("{:?}", login(&Key::generate(), "someone".into()));
    println!(
        "{:?}",
        sign_message(&SigningKey::from_bytes(&[7; 32]), b"message")
    );
}
