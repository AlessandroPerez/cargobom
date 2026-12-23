//! Each function digests on a line of its own, and uses the digest as what a map finds an entry
//! by: that alone is harmless. What else becomes of it is in this package's own code.
use std::collections::HashMap;
use std::fmt;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use sha2::{Digest, Sha256};

type Seen = HashMap<[u8; 32], usize>;

fn seal(key: &[u8; 32], text: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(key.into());
    cipher.encrypt(Nonce::from_slice(&[0; 12]), text).unwrap()
}

// --- Harmless

pub fn found_by(data: &[u8]) -> usize {
    let mut seen = Seen::new();
    let id: [u8; 32] = Sha256::digest(data).into();
    seen.insert(id, data.len());
    seen.len()
}

/// Through a closure that does nothing else with it.
pub fn found_by_in_a_closure(data: &[u8]) -> usize {
    let mut seen = Seen::new();
    let id: [u8; 32] = Sha256::digest(data).into();
    Some(id).map(|id| seen.insert(id, data.len()));
    seen.len()
}

// --- A key as well

pub fn key_in_a_helper(data: &[u8]) -> Vec<u8> {
    let mut seen = Seen::new();
    let id: [u8; 32] = Sha256::digest(data).into();
    seen.insert(id, data.len());
    seal(&id, b"helper")
}

pub fn key_in_a_closure(data: &[u8]) -> Vec<u8> {
    let mut seen = Seen::new();
    let id: [u8; 32] = Sha256::digest(data).into();
    seen.insert(id, data.len());
    Some(id).map(|k| seal(&k, b"closure")).unwrap()
}

fn sealed(key: [u8; 32]) -> Vec<u8> {
    seal(&key, b"by name")
}

pub fn key_in_a_function_by_name(data: &[u8]) -> Vec<u8> {
    let mut seen = Seen::new();
    let id: [u8; 32] = Sha256::digest(data).into();
    seen.insert(id, data.len());
    Some(id).map(sealed).unwrap()
}

struct Last([u8; 32]);

impl Drop for Last {
    fn drop(&mut self) {
        std::fs::write("last", seal(&self.0, b"dropped")).unwrap();
    }
}

pub fn key_when_dropped(data: &[u8]) {
    let mut seen = Seen::new();
    let id: [u8; 32] = Sha256::digest(data).into();
    seen.insert(id, data.len());
    let _last = Last(id);
}

struct Shown([u8; 32]);

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", seal(&self.0, b"shown").len())
    }
}

pub fn key_when_shown(data: &[u8]) -> usize {
    let mut seen = Seen::new();
    let id: [u8; 32] = Sha256::digest(data).into();
    seen.insert(id, data.len());
    Shown(id).to_string().len()
}

struct Stream([u8; 32], u8);

impl Iterator for Stream {
    type Item = u8;
    fn next(&mut self) -> Option<u8> {
        self.1 += 1;
        seal(&self.0, &[self.1]).first().copied()
    }
}

pub fn key_of_an_iterator(data: &[u8]) -> Vec<u8> {
    let mut seen = Seen::new();
    let id: [u8; 32] = Sha256::digest(data).into();
    seen.insert(id, data.len());
    Stream(id, 0).take(16).collect()
}
