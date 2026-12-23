//! A function a thread's variable holds, its value a constant.
fn by_blake3(b: &[u8]) -> Vec<u8> {
    blake3::hash(b).as_bytes().to_vec()
}

struct Hasher {
    run: fn(&[u8]) -> Vec<u8>,
}

thread_local! {
    static HASHER: Hasher = const { Hasher { run: by_blake3 } };
}

fn main() {
    let b = std::env::args().next().unwrap_or_default();
    println!("{:x?}", HASHER.with(|h| (h.run)(b.as_bytes())));
}
