use ring::digest::{self, Algorithm, Digest};

pub struct Cfg {
    pub alg: &'static Algorithm,
}

const fn make() -> Cfg {
    Cfg { alg: &digest::SHA256 }
}

pub static MADE: Cfg = make();

pub fn made(data: &[u8]) -> Digest {
    digest::digest(MADE.alg, data)
}

pub fn alg() -> &'static Algorithm {
    &digest::SHA384
}

pub trait Marker {
    fn alg() -> &'static Algorithm;
}

pub struct LongMarkerTypeName;

impl Marker for LongMarkerTypeName {
    fn alg() -> &'static Algorithm {
        &digest::SHA512_256
    }
}

pub fn digest_of_the_message<M: Marker>(data: &[u8]) -> Digest {
    digest::digest(M::alg(), data)
}

pub fn key() -> [u8; 32] {
    [7; 32]
}
