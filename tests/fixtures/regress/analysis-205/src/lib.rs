//! The generic functions run what these hold; nothing runs `UNUSED`.
use sha2::Digest;
use std::sync::LazyLock;

static LAZY: LazyLock<Vec<u8>> = LazyLock::new(|| sha2::Sha256::digest(b"a").to_vec());

/// Points at the static by a constant.
struct Table {
    first: &'static LazyLock<Vec<u8>>,
}

static OF_TABLE: LazyLock<Vec<u8>> = LazyLock::new(|| sha2::Sha512::digest(b"b").to_vec());

const TABLE: Table = Table { first: &OF_TABLE };

#[allow(dead_code)]
static UNUSED: LazyLock<Vec<u8>> = LazyLock::new(|| sha2::Sha384::digest(b"c").to_vec());

fn by_md5(b: &[u8]) -> Vec<u8> {
    md5::Md5::digest(b).to_vec()
}

const RUN: fn(&[u8]) -> Vec<u8> = by_md5;

fn by_sha1(b: &[u8]) -> Vec<u8> {
    sha1::Sha1::digest(b).to_vec()
}

pub const PUBLIC: fn(&[u8]) -> Vec<u8> = by_sha1;

fn by_blake(b: &[u8]) -> Vec<u8> {
    blake2::Blake2b512::digest(b).to_vec()
}

thread_local! {
    static HASH: std::cell::Cell<fn(&[u8]) -> Vec<u8>> = const { std::cell::Cell::new(by_blake) };
}

pub fn lazy<T: AsRef<[u8]>>(t: T) -> usize {
    LAZY.len() + t.as_ref().len()
}

pub fn constant<T: AsRef<[u8]>>(t: T) -> Vec<u8> {
    RUN(t.as_ref())
}

pub fn local<T: AsRef<[u8]>>(t: T) -> Vec<u8> {
    HASH.with(|h| (h.get())(t.as_ref()))
}

pub fn table<T: AsRef<[u8]>>(t: T) -> usize {
    TABLE.first.len() + t.as_ref().len()
}
