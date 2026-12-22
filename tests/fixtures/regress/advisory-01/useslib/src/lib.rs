//! A library: what its users may run through its generic functions and its public interface.
use vuln::{Codec, Digest};

pub use vuln::Alias;

pub fn generic<T: AsRef<[u8]>>(t: T) -> u32 {
    t.as_ref().len() as u32 + helper(1)
}

fn helper(x: u32) -> u32 {
    shared::value() + x
}

pub fn chosen<C: Codec>(c: C) -> u32 {
    c.decode()
}

pub fn known() -> u32 {
    vuln::ShaA.digest()
}
