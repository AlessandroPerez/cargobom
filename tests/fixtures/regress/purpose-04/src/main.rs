//! Digests and random numbers near a key. Those of the first part come close to one and are not
//! it, so none is there for security; those of the second part become one by a long way.

use std::collections::HashSet;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use aes_gcm::aead::{Aead, AeadInPlace};
use aes_gcm::{Aes256Gcm, KeyInit};
use aes256ctr_poly1305aes::{Aes256CtrPoly1305Aes, Nonce};
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};

type Id = [u8; 32];

fn sealed(key: &Id, data: &[u8]) -> Vec<u8> {
    Aes256Gcm::new(key.into())
        .encrypt(&[1; 12].into(), data)
        .unwrap()
}

// --- Not the key

/// Kept beside the key, behind the same lock.
struct State {
    seen: HashSet<Id>,
    key: Option<Vec<u8>>,
}

impl State {
    fn key(&self) -> Option<Id> {
        self.key.as_deref()?.try_into().ok()
    }
}

fn beside(data: &[u8], state: &Arc<Mutex<State>>) -> Vec<u8> {
    let id: Id = Sha256::digest(data).into();
    let mut held = state.lock().unwrap();
    if !held.seen.insert(id) {
        return Vec::new();
    }
    let key = held.key().unwrap();
    drop(held);
    sealed(&key, data)
}

/// In a variable that is written anew before the key is made of it.
fn before(data: &[u8], key: &Id, seen: &mut HashSet<Id>) -> Vec<u8> {
    let mut slot: Id = Sha256::digest(data).into();
    seen.insert(slot);
    slot = *key;
    slot[0] ^= 1;
    sealed(&slot, data)
}

/// In a variable the key was made of before.
fn after(data: &[u8], key: &Id, seen: &mut HashSet<Id>) -> Vec<u8> {
    let mut slot = *key;
    slot[0] ^= 2;
    let out = sealed(&slot, data);
    slot = Sha256::digest(data).into();
    seen.insert(slot);
    out
}

/// Put in the place of the key.
fn instead(data: &[u8], key: &Id, seen: &mut HashSet<Id>) -> Vec<u8> {
    let mut slot = *key;
    let old = std::mem::replace(&mut slot, Sha256::digest(data).into());
    seen.insert(slot);
    sealed(&old, data)
}

/// Chooses the key, by its place and by its rank.
fn chooses(data: &[u8], keys: &[Id]) -> Vec<u8> {
    let at = Sha256::digest(data)[0] as usize;
    sealed(&keys[at % keys.len()], data)
}

fn chosen(data: &[u8], keys: &[Id]) -> Vec<u8> {
    let first = keys.iter().max_by_key(|k| -> Id {
        Sha256::new()
            .chain_update(k)
            .chain_update(data)
            .finalize()
            .into()
    });
    sealed(first.unwrap(), data)
}

/// Says where the key begins.
fn offset(data: &[u8], material: &[u8]) -> Vec<u8> {
    let at = rand::thread_rng().gen_range(0..material.len() - 32);
    sealed(material[at..at + 32].try_into().unwrap(), data)
}

/// Encrypted, and what the encryption gives authenticated.
fn content(data: &[u8], key: &Id) -> Vec<u8> {
    let id: Id = Sha256::digest(data).into();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    mac.update(&sealed(key, &id));
    mac.finalize().into_bytes().to_vec()
}

// --- The key

/// A type of the program's, made by its own `From`.
struct Key {
    label: String,
    bytes: Id,
}

impl From<Id> for Key {
    fn from(bytes: Id) -> Self {
        Key {
            label: "key".into(),
            bytes,
        }
    }
}

fn converted(data: &[u8]) -> Vec<u8> {
    let id: Id = Sha256::digest(data).into();
    let key: Key = id.into();
    println!("{}", key.label);
    sealed(&key.bytes, data)
}

/// By closures the standard library runs, one of which is not given it.
fn mapped(data: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let key = data
        .map(|d| -> Id { Sha256::digest(d).into() })
        .ok_or("none")
        .map_err(|e| e.to_uppercase())?;
    Ok(sealed(&key, b"mapped"))
}

/// Not the key: authenticated beside the message, as a MAC would.
fn associated(data: &[u8], key: &Id) -> Vec<u8> {
    let (id, mut out) = (Sha256::digest(data), data.to_vec());
    Aes256Gcm::new(key.into())
        .encrypt_in_place(&[2; 12].into(), &id, &mut out)
        .unwrap();
    out
}

/// The nonce of a cipher that is not known, and written with what it encrypts.
fn unknown(data: &[u8], key: &[u8; 64]) -> Vec<u8> {
    let mut nonce = Nonce::default();
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut out = nonce.to_vec();
    out.extend_from_slice(data);
    let tag = Aes256CtrPoly1305Aes::new(key.into())
        .encrypt_in_place_detached(&nonce, &[], &mut out[16..])
        .map_err(|e| format!("{e}: {nonce:?}"));
    out.extend_from_slice(&tag.unwrap());
    out
}

/// As text.
fn shown(data: &[u8], key: &Id) -> Vec<u8> {
    let id = hex::encode(Sha256::digest(data));
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    mac.update(format!("id={id}").as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// In the next turn of a loop.
fn ratchet(data: &[u8], seed: &Id) -> Vec<u8> {
    let (mut key, mut out) = (*seed, Vec::new());
    for part in data.chunks(16) {
        out.extend(sealed(&key, part));
        key = Sha256::digest(key).into();
    }
    out
}

/// Across an `await`.
struct Once(bool);

impl Future for Once {
    type Output = ();
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if std::mem::replace(&mut self.0, true) {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

async fn awaited(data: &[u8]) -> Vec<u8> {
    let key: Id = Sha256::digest(data).into();
    Once(false).await;
    sealed(&key, data)
}

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(out) = f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            return out;
        }
    }
}

fn main() {
    let data = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let keys: Vec<Id> = data
        .chunks_exact(32)
        .map(|k| k.try_into().unwrap())
        .collect();
    let mut seen = HashSet::new();
    let state = Arc::new(Mutex::new(State {
        seen: HashSet::new(),
        key: Some(keys[0].to_vec()),
    }));
    let all = [
        beside(&data, &state),
        before(&data, &keys[0], &mut seen),
        after(&data, &keys[0], &mut seen),
        instead(&data, &keys[0], &mut seen),
        chooses(&data, &keys),
        chosen(&data, &keys),
        offset(&data, &data),
        content(&data, &keys[0]),
        converted(&data),
        mapped(data.get(..8)).unwrap(),
        associated(&data, &keys[0]),
        unknown(&data, data[..64].try_into().unwrap()),
        shown(&data, &keys[0]),
        ratchet(&data, &keys[0]),
        run(awaited(&data)),
    ];
    println!("{} {}", all.concat().len(), seen.len());
}
