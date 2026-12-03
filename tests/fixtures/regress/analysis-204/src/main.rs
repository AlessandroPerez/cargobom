use ring::{digest, hmac};

fn main() {
    let data = b"some data";
    // a static each version makes with a function of its own
    println!("{:?}", old::made(data));
    println!("{:?}", new::made(data));
    // a function made for a type of its own crate: its name is long with the crate's identity
    println!("{:?}", old::digest_of_the_message::<old::LongMarkerTypeName>(data));
    println!("{:?}", digest::digest(old::alg(), data));
    // a key either version's function of one name makes
    let key = if std::env::args().count() > 1 { old::key() } else { new::key() };
    let key = hmac::Key::new(hmac::HMAC_SHA256, &key);
    println!("{:?} {}", hmac::sign(&key, data), env!("PROBE_KEY_BYTES"));
}
