use ring::digest::{self, Algorithm, Digest};

pub fn alg() -> &'static Algorithm {
    &digest::SHA256
}

pub fn with(alg: &'static Algorithm, data: &[u8]) -> Digest {
    digest::digest(alg, data)
}

pub struct Kept {
    pub alg: &'static Algorithm,
}

pub fn kept() -> Kept {
    Kept { alg: &digest::SHA1_FOR_LEGACY_USE_ONLY }
}

pub fn only_old(data: &[u8]) -> Digest {
    digest::digest(alg(), data)
}
