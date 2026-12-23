//! What the result of a hash or of a random draw is used for, one function a case.

use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use rand::seq::SliceRandom;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

/// The key of a map, and nothing else.
fn map_key(data: &[u8], seen: &mut HashMap<[u8; 32], usize>) -> usize {
    let id: [u8; 32] = Sha256::digest(data).into();
    *seen.entry(id).or_insert(0) += 1;
    seen.len()
}

/// The elements of a set, made by a closure.
fn set_of(items: &[&[u8]]) -> usize {
    let ids: HashSet<Vec<u8>> = items.iter().map(|i| Sha256::digest(i).to_vec()).collect();
    ids.len()
}

/// The key of a map, and shown.
fn key_and_shown(data: &[u8], seen: &mut HashMap<Vec<u8>, usize>) {
    let id = Sha256::digest(data).to_vec();
    println!("{id:?}");
    seen.insert(id, data.len());
}

/// The digest of a token, looked up: what was hashed is a secret.
fn session(sessions: &mut HashMap<[u8; 32], u32>) -> [u8; 32] {
    let mut token = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token);
    sessions.insert(Sha256::digest(token).into(), 1);
    token
}

/// A file's name, through a function of the program and a crate that is not read as crypto.
fn name_of(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn stored(dir: &Path, data: &[u8]) -> PathBuf {
    let path = dir.join(name_of(data));
    std::fs::write(&path, data).unwrap();
    path
}

/// The key of a MAC, kept in a field first.
struct Keyed {
    key: [u8; 64],
}

impl Keyed {
    fn new(secret: &[u8]) -> Self {
        let mut hasher = Sha512::new();
        hasher.update(secret);
        Keyed {
            key: hasher.finalize().into(),
        }
    }

    fn tag(&self, message: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.key).unwrap();
        mac.update(message);
        mac.finalize().into_bytes().to_vec()
    }
}

/// What is signed.
fn signed(key: &SigningKey, data: &[u8]) -> Vec<u8> {
    let digest = Sha256::digest(data);
    key.sign(&digest).to_vec()
}

/// Compared with what is expected: a file's integrity, or an authenticator.
fn checked(data: &[u8], expected: &[u8]) -> bool {
    Sha256::digest(data).as_slice() == expected
}

fn authenticated(data: &[u8], expected: &[u8]) -> bool {
    Sha256::digest(data).as_slice().ct_eq(expected).into()
}

/// Shown to who runs the program.
fn shown(data: &[u8]) {
    println!("{:x}", Sha256::digest(data));
}

/// Kept in a static, and sent to another thread: not followed.
static LAST: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();

fn kept(data: &[u8]) {
    let last = LAST.get_or_init(Default::default);
    *last.lock().unwrap() = Sha256::digest(data).to_vec();
}

fn sent(data: &[u8]) -> Vec<u8> {
    let (to, from) = mpsc::channel::<Vec<u8>>();
    to.send(Sha256::digest(data).to_vec()).unwrap();
    from.recv().unwrap()
}

/// Through a trait object.
trait Name {
    fn name(&self, data: &[u8]) -> Vec<u8>;
}

struct ByHash;

impl Name for ByHash {
    fn name(&self, data: &[u8]) -> Vec<u8> {
        Sha256::digest(data).to_vec()
    }
}

fn through_object(by: &dyn Name, data: &[u8]) -> usize {
    by.name(data).len()
}

/// Run by the standard library: a hash function on each element, and the program's own writer.
fn listed(items: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let digests = items.iter().map(Sha256::digest);
    digests.map(|d| Sha512::digest(d).to_vec()).collect()
}

struct IntoMac(Hmac<Sha256>);

impl std::fmt::Write for IntoMac {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.update(s.as_bytes());
        Ok(())
    }
}

fn written(data: &[u8], key: &[u8]) -> bool {
    let mut to = IntoMac(<Hmac<Sha256> as Mac>::new_from_slice(key).unwrap());
    write!(to, "{:x}", Sha256::digest(data)).unwrap();
    to.0.verify_slice(data).is_ok()
}

/// One generator for an order and for a key: the order is not the key's.
fn both(items: &mut [u32]) -> Aes256Gcm {
    let mut rng = rand::thread_rng();
    items.shuffle(&mut rng);
    let mut key = [0u8; 32];
    rng.fill_bytes(&mut key);
    Aes256Gcm::new(&key.into())
}

/// Random draws: a key, a nonce, an order, a pause, a choice, a token.
fn encrypted(data: &[u8]) -> Vec<u8> {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill(&mut nonce);
    let cipher = Aes256Gcm::new(&key.into());
    cipher.encrypt(&nonce.into(), data).unwrap()
}

fn shuffled(mut items: Vec<u32>) -> Vec<u32> {
    items.shuffle(&mut rand::thread_rng());
    items
}

fn paused() {
    let extra = rand::thread_rng().gen_range(0..100);
    std::thread::sleep(Duration::from_millis(500 + extra));
}

fn chosen() -> &'static str {
    if rand::thread_rng().gen_bool(0.5) {
        "a"
    } else {
        "b"
    }
}

fn token() -> String {
    let bytes: [u8; 16] = rand::random();
    hex::encode(bytes)
}

fn main() {
    let data = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let mut seen = HashMap::new();
    println!("{} {}", map_key(&data, &mut seen), set_of(&[&data]));
    stored(Path::new("store"), &data);
    let tag = Keyed::new(&data).tag(b"message");
    let signature = signed(&SigningKey::from_bytes(&[7; 32]), &data);
    println!(
        "{} {}",
        checked(&data, &tag),
        authenticated(&data, &signature)
    );
    shown(&data);
    kept(&data);
    println!("{}", sent(&data).len() + through_object(&ByHash, &data));
    std::fs::write("out", encrypted(&data)).unwrap();
    println!("{:?} {}", shuffled(vec![1, 2, 3]), chosen());
    paused();
    println!("{}", token());
    println!("{} {}", listed(&[data.clone()]).len(), written(&data, &tag));
    let cipher = both(&mut [1, 2, 3]);
    let sealed = cipher.encrypt(&[1u8; 12].into(), &data[..]);
    println!("{}", sealed.is_ok());
    key_and_shown(&data, &mut HashMap::new());
    println!("{:?}", session(&mut HashMap::new()));
}
