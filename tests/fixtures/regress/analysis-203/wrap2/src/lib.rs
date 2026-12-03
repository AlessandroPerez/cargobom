use ring::digest::{self, Algorithm, Digest};

pub fn alg() -> &'static Algorithm {
    &digest::SHA512
}

pub fn with(alg: &'static Algorithm, data: &[u8]) -> Digest {
    digest::digest(alg, data)
}

pub struct Kept {
    pub alg: &'static Algorithm,
}

pub fn kept() -> Kept {
    Kept { alg: &digest::SHA512_256 }
}
