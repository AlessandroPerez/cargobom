use hmac::{Hmac, Mac};
use sha1::{Digest, Sha1};

fn name(digest: &[u8; 20]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Not non-security: the first element of the vector is a key.
fn keyed(text: &str) -> Vec<u8> {
    let digest: [u8; 20] = Sha1::digest(text).into();
    std::fs::write(name(&digest), text).unwrap();
    let keys = vec![digest, [0; 20]];
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&keys[0]).unwrap();
    mac.update(text.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// Not non-security: the elements are printed.
fn printed(text: &str) {
    let digest: [u8; 20] = Sha1::digest(text).into();
    std::fs::write(name(&digest), text).unwrap();
    for one in vec![digest] {
        println!("{one:?}");
    }
}

/// Non-security: each element is a file's name.
fn named(text: &str) {
    let digest: [u8; 20] = Sha1::digest(text).into();
    for one in vec![digest, [0; 20]] {
        std::fs::write(name(&one), text).unwrap();
    }
}

fn main() {
    let text = std::env::args().next().unwrap();
    let tag = keyed(&text);
    printed(&text);
    named(&text);
    std::fs::write("tag", tag).unwrap();
}
