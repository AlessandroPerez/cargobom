//! What a policy says of each use, by what the CBOM says of it: see `policy.toml`.

use std::collections::HashMap;
use std::path::Path;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use hmac::{Hmac, Mac};
use ml_kem::kem::Encapsulate;
use ml_kem::{KemCore, MlKem768, MlKem1024};
use rand::RngCore;
use rand::rngs::OsRng;
use rsa::{Oaep, RsaPrivateKey};
use sha1::{Digest, Sha1};
use sha2::{Sha224, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

/// SHA-1 for the key of a cache, and nothing else.
fn cached(data: &[u8], seen: &mut HashMap<[u8; 20], usize>) -> usize {
    let id: [u8; 20] = Sha1::digest(data).into();
    *seen.entry(id).or_insert(0) += 1;
    seen.len()
}

/// SHA-1 that is compared with one somebody sent.
fn unchanged(data: &[u8], sent: &[u8]) -> bool {
    Sha1::digest(data).as_slice() == sent
}

/// SHA-1 of which a key is made.
fn keyed(password: &[u8], message: &[u8]) -> Vec<u8> {
    let key = Sha1::digest(password);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// SHA-1 inside of a MAC and of a key derivation.
fn tagged(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

fn stretched(password: &[u8], salt: &[u8]) -> [u8; 32] {
    pbkdf2::pbkdf2_hmac_array::<Sha1, 32>(password, salt, 1000)
}

fn short(data: &[u8]) -> Vec<u8> {
    Sha224::digest(data).to_vec()
}

/// A nonce that is a constant, one that was drawn, and one that is either.
fn sealed(key: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(key.into());
    cipher.encrypt(&[7u8; 12].into(), message).unwrap()
}

fn sealed_fresh(key: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    cipher.encrypt(&nonce.into(), message).unwrap()
}

fn sealed_either(key: &[u8; 16], message: &[u8], fresh: bool) -> Vec<u8> {
    let cipher = Aes128Gcm::new(key.into());
    let nonce = if fresh { rand::random() } else { [9u8; 12] };
    cipher.encrypt(&nonce.into(), message).unwrap()
}

/// Key establishment, that a quantum computer breaks and that it does not.
fn agreed(theirs: [u8; 32]) -> [u8; 32] {
    let mine = StaticSecret::random_from_rng(OsRng);
    mine.diffie_hellman(&PublicKey::from(theirs)).to_bytes()
}

fn encapsulated() -> (Vec<u8>, Vec<u8>) {
    let (_, small) = MlKem768::generate(&mut OsRng);
    let (_, large) = MlKem1024::generate(&mut OsRng);
    let (_, a) = small.encapsulate(&mut OsRng).unwrap();
    let (_, b) = large.encapsulate(&mut OsRng).unwrap();
    (a.to_vec(), b.to_vec())
}

/// RSA with keys of a size that is read from the arguments, and of one that is not enough.
fn encrypted(bits: usize, message: &[u8]) -> Vec<u8> {
    let key = RsaPrivateKey::new(&mut OsRng, bits).unwrap();
    let public = key.to_public_key();
    public.encrypt(&mut OsRng, Oaep::new::<Sha256>(), message).unwrap()
}

fn encrypted_short(message: &[u8]) -> Vec<u8> {
    let key = RsaPrivateKey::new(&mut OsRng, 1024).unwrap();
    let public = key.to_public_key();
    public.encrypt(&mut OsRng, Oaep::new::<Sha256>(), message).unwrap()
}

/// Never called.
#[allow(dead_code)]
fn unused(data: &[u8]) -> Vec<u8> {
    Sha1::digest(data).to_vec()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(Path::new(&args[1])).unwrap();
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let mut seen = HashMap::new();
    println!("{}", cached(&data, &mut seen));
    println!("{}", unchanged(&data, args[2].as_bytes()));
    println!("{:?}", keyed(args[3].as_bytes(), &data));
    println!("{:?}", tagged(&key, &data));
    println!("{:?}", stretched(args[3].as_bytes(), &key));
    println!("{:?}", short(&data));
    println!("{:?}", sealed(&key, &data));
    println!("{:?}", sealed_fresh(&key, &data));
    let half: [u8; 16] = key[..16].try_into().unwrap();
    println!("{:?}", sealed_either(&half, &data, args.len() > 4));
    println!("{:?}", agreed(key));
    println!("{:?}", encapsulated());
    println!("{:?}", encrypted(args[4].parse().unwrap(), &data));
    println!("{:?}", encrypted_short(&data));
}
