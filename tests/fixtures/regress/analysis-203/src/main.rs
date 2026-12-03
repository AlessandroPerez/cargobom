use ring::digest::{self, Algorithm};

// one function made for a function of each version: its name is written with both crates,
// `both::<fn() -> .. {wrap::alg}, fn() -> .. {wrap::alg}>`
fn both<A: Fn() -> &'static Algorithm, B: Fn() -> &'static Algorithm>(a: A, b: B, data: &[u8]) {
    println!("{:?}", digest::digest(a(), data));
    println!("{:?}", digest::digest(b(), data));
}

fn main() {
    both(old::alg, new::alg, b"some data");
}
