//! Where the result of a hash or a draw goes, through what may fail: a function returns the
//! value or an error, and the error is not the value. Each function says what its operation is.

use std::collections::HashMap;
use std::fmt;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use sha2::{Digest, Sha256};

type Id = [u8; 32];
type Seen = HashMap<Id, usize>;

#[derive(Debug)]
enum Error {
    Io(std::io::Error),
    Random(getrandom::Error),
    Empty(usize),
    Wrong(String),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<getrandom::Error> for Error {
    fn from(e: getrandom::Error) -> Self {
        Error::Random(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::Random(e) => write!(f, "random: {e}"),
            Error::Empty(n) => write!(f, "empty: {n}"),
            Error::Wrong(s) => write!(f, "wrong: {s}"),
        }
    }
}

/// Two random values: a key, and a number that is only a map's key. The error of drawing one is
/// the error of the function, and holds neither.
struct Pair {
    key: Id,
    number: Id,
}

fn pair() -> Result<Pair, Error> {
    let mut key = [0; 32];
    getrandom::fill(&mut key)?;
    let mut number = [0; 32];
    getrandom::fill(&mut number)?;
    Ok(Pair { key, number })
}

/// Non-security: returned as `Ok`, through `?`, `map_err` and `and_then`, and a map's key. Each
/// error on the way is printed.
fn id_of(data: &[u8]) -> Result<Id, Error> {
    if data.is_empty() {
        return Err(Error::Empty(data.len()));
    }
    Ok(Sha256::digest(data).into())
}

fn checked(data: &[u8]) -> Result<Id, String> {
    let id = id_of(data).map_err(|e| e.to_string())?;
    Ok(id)
        .and_then(|id: Id| Ok::<Id, Error>(id))
        .map_err(|e| format!("{e}"))
}

fn remember(data: &[u8], seen: &mut Seen) -> Result<(), String> {
    seen.insert(checked(data)?, 1);
    Ok(())
}

/// Undetermined: the error holds the digest, and is printed.
fn in_the_error(data: &[u8], seen: &mut Seen) -> Result<(), Error> {
    let id: Id = Sha256::digest(data).into();
    if seen.insert(id, 1).is_some() {
        return Err(Error::Wrong(format!("{id:?}")));
    }
    Ok(())
}

/// Undetermined: a closure makes the error of the value.
fn made_an_error(data: &[u8], seen: &mut Seen) -> Result<usize, Error> {
    let id: Result<Id, Error> = Ok(Sha256::digest(data).into());
    id.and_then(|id| {
        seen.insert(id, 1)
            .ok_or_else(|| Error::Wrong(format!("{id:?}")))
    })
}

/// Undetermined: an `io::Error` is made of the digest.
fn as_io_error(data: &[u8], seen: &mut Seen) -> Result<(), Error> {
    let id: Id = Sha256::digest(data).into();
    seen.insert(id, 1);
    Err(std::io::Error::other(format!("{id:?}")).into())
}

/// Undetermined: the digest is on the side of the error, which is taken out of it.
fn on_the_other_side(data: &[u8], seen: &mut Seen) -> Id {
    let id: Result<usize, Id> = Err(Sha256::digest(data).into());
    let id = id.unwrap_err();
    seen.insert(id, 1);
    id
}

/// Non-security: a map's key. The draw is made in uuid, for this call.
fn by_wrapper(seen: &mut HashMap<uuid::Uuid, usize>) {
    seen.insert(uuid::Uuid::new_v4(), 1);
}

/// Security: the same function's, a key of AES.
fn key_by_wrapper(data: &[u8]) -> Vec<u8> {
    let id = uuid::Uuid::new_v4();
    let mut key = [0; 32];
    key[..16].copy_from_slice(id.as_bytes());
    Aes256Gcm::new(&key.into())
        .encrypt(&[1; 12].into(), data)
        .unwrap()
}

/// Security: the first is the nonce of an encryption. Undetermined: the second is a part of what
/// it encrypts, which may be anything.
fn sealed_number(key: &Id) -> Result<Vec<u8>, Error> {
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce)?;
    let mut number = [0; 16];
    getrandom::fill(&mut number)?;
    Ok(Aes256Gcm::new(key.into())
        .encrypt(&nonce.into(), &number[..])
        .unwrap())
}

/// Security: what is derived from the first digest is a key, as the second is compared in constant
/// time. Undetermined: what is derived from the third is a label that is shown.
fn derived_from(data: &[u8], tag: &Id) -> bool {
    let mut key = [0; 32];
    let first = Sha256::digest([data, b"1"].concat());
    hkdf::Hkdf::<Sha256>::new(None, &first)
        .expand(b"key", &mut key)
        .unwrap();
    let _ = Aes256Gcm::new(&key.into()).encrypt(&[2; 12].into(), data);
    let second = Sha256::digest([data, b"2"].concat());
    let third = Sha256::digest([data, b"3"].concat());
    let (label, _) = hkdf::Hkdf::<Sha256>::extract(Some(b"label"), &third);
    println!("{:?}", &label[..4]);
    ctutils::CtEq::ct_eq(second.as_slice(), tag.as_slice()).to_bool()
}

/// Undetermined, both: the digests are only maps' keys, but of a key derived and of a text
/// decrypted, which may be secrets that are looked up by their digest.
fn of_secrets(data: &[u8], key: &Id, seen: &mut Seen) {
    let mut derived = [0; 32];
    hkdf::Hkdf::<Sha256>::new(None, key)
        .expand(b"token", &mut derived)
        .unwrap();
    seen.insert(Sha256::digest(derived).into(), 1);
    let opened = Aes256Gcm::new(key.into())
        .decrypt(&[1; 12].into(), data)
        .unwrap();
    let mut hasher = Sha256::new();
    hasher.update(&opened);
    seen.insert(hasher.finalize().into(), 1);
}

/// Undetermined: code in another language calls it.
#[unsafe(no_mangle)]
extern "C" fn purpose_03_random(out: *mut u8, len: usize) -> i32 {
    let out = unsafe { std::slice::from_raw_parts_mut(out, len) };
    getrandom::fill(out).map_or(1, |()| 0)
}

fn run(data: &[u8]) -> Result<(), Error> {
    let mut seen = Seen::new();
    let Pair { key, number } = pair()?;
    seen.insert(number, 1);
    let sealed = Aes256Gcm::new(&key.into())
        .encrypt(&[1; 12].into(), data)
        .unwrap();
    std::fs::write("sealed", sealed)?;
    if let Err(e) = remember(data, &mut seen) {
        println!("{e}");
    }
    in_the_error(data, &mut seen)?;
    println!("{}", made_an_error(data, &mut seen)?);
    println!("{:?}", on_the_other_side(data, &mut seen));
    by_wrapper(&mut HashMap::new());
    of_secrets(data, &[9; 32], &mut Seen::new());
    println!("{}", derived_from(data, &[3; 32]));
    std::fs::write("again", key_by_wrapper(data))?;
    std::fs::write("number", sealed_number(&[7; 32])?)?;
    as_io_error(data, &mut seen)
}

fn main() {
    let data = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    if let Err(e) = run(&data) {
        println!("{e} {e:?}");
    }
}
