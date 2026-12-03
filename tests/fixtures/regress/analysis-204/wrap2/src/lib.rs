use ring::digest::{self, Algorithm, Digest};

pub struct Cfg {
    pub alg: &'static Algorithm,
}

const fn make() -> Cfg {
    Cfg { alg: &digest::SHA512 }
}

pub static MADE: Cfg = make();

pub fn made(data: &[u8]) -> Digest {
    digest::digest(MADE.alg, data)
}

pub fn key() -> [u8; 32] {
    [9; 32]
}
