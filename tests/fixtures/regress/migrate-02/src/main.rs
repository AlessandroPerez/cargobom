//! Each function makes its own exchange, so that what is said of each is of its line alone.
use hkdf::Hkdf;
use kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, KemCore, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

type Ek = <MlKem768 as KemCore>::EncapsulationKey;
type Dk = <MlKem768 as KemCore>::DecapsulationKey;

struct Peer {
    dh: PublicKey,
    ek: Ek,
}

fn own() -> StaticSecret {
    StaticSecret::random_from_rng(rand::thread_rng())
}

fn expand(ikm: &[u8]) -> [u8; 32] {
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, ikm)
        .expand(b"key", &mut key)
        .unwrap();
    key
}

// --- Hybrids

/// Both in one buffer, that a derivation takes.
fn joined(peer: &Peer) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(dh.as_bytes());
    ikm.extend_from_slice(&ss);
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, &ikm)
        .expand(b"joined", &mut key)
        .unwrap();
    key
}

/// The same with the derivation in a function that others call with less.
fn joined_in_a_call(peer: &Peer) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    expand(&[dh.as_bytes().as_slice(), ss.as_slice()].concat())
}

/// One after the other into a hash, as X-Wing has them.
fn hashed(peer: &Peer, dk: &Dk, ct: &Ciphertext<MlKem768>) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let ss = dk.decapsulate(ct).unwrap();
    let mut h = sha3::Sha3_256::new();
    h.update(ss);
    h.update(dh.as_bytes());
    h.update(peer.dh.as_bytes());
    h.finalize().into()
}

/// The exchange first: when the hash gives its digest, both are in.
fn hashed_after(peer: &Peer, dk: &Dk, ct: &Ciphertext<MlKem768>) -> Option<[u8; 32]> {
    let dh = own().diffie_hellman(&peer.dh);
    if !dh.was_contributory() {
        return None;
    }
    let ss = dk.decapsulate(ct).ok()?;
    let digest = Sha256::new()
        .chain_update(dh.as_bytes())
        .chain_update(ss)
        .finalize();
    Some(digest.into())
}

/// One as the salt of the other, by a function that takes the two.
fn salted(peer: &Peer) -> [u8; 32] {
    fn combine(classical: &[u8; 32], quantum: &[u8]) -> [u8; 32] {
        let mut key = [0; 32];
        Hkdf::<Sha256>::new(Some(classical), quantum)
            .expand(b"salted", &mut key)
            .unwrap();
        key
    }
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    combine(dh.as_bytes(), &ss)
}

struct Secrets {
    classical: Zeroizing<[u8; 32]>,
    quantum: Zeroizing<Vec<u8>>,
}

/// Through a type of the program's, and one that clears its content.
fn kept(peer: &Peer) -> [u8; 32] {
    fn agree(peer: &Peer) -> Secrets {
        let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
        Secrets {
            classical: Zeroizing::new(own().diffie_hellman(&peer.dh).to_bytes()),
            quantum: Zeroizing::new(ss.to_vec()),
        }
    }
    let secrets = agree(peer);
    let mut ikm = Zeroizing::new(Vec::new());
    ikm.extend_from_slice(secrets.classical.as_slice());
    ikm.extend_from_slice(&secrets.quantum);
    expand(&ikm)
}

/// The secret of the exchange is derived from first, and what that gives goes in with the KEM's.
fn in_two_steps(peer: &Peer) -> [u8; 32] {
    let first = expand(own().diffie_hellman(&peer.dh).as_bytes());
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(&first), &ss)
        .expand(b"two steps", &mut key)
        .unwrap();
    key
}

// --- In part, or not at all

/// Each into a derivation of its own.
fn apart(peer: &Peer) -> [[u8; 32]; 2] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    [expand(dh.as_bytes()), expand(&ss)]
}

/// Each by itself into the same call.
fn in_turn(peer: &Peer) -> Vec<[u8; 32]> {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let mut keys = Vec::new();
    for one in [dh.as_bytes().as_slice(), ss.as_slice()] {
        keys.push(Sha256::digest(one).into());
    }
    keys
}

/// One or the other.
fn either(peer: &Peer, quantum: bool) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let mut secret = [0; 32];
    if quantum {
        secret.copy_from_slice(&ss);
    } else {
        secret.copy_from_slice(dh.as_bytes());
    }
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, &secret)
        .expand(b"either", &mut key)
        .unwrap();
    key
}

/// The KEM's only where the peer has one.
fn sometimes(peer: &Peer, quantum: bool) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let mut ikm = dh.as_bytes().to_vec();
    if quantum {
        let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
        ikm.extend_from_slice(&ss);
    }
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, &ikm)
        .expand(b"sometimes", &mut key)
        .unwrap();
    key
}

/// With the ciphertext, which all can read, and not the secret.
fn with_the_ciphertext(peer: &Peer) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (ct, _) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    Sha256::new()
        .chain_update(dh.as_bytes())
        .chain_update(ct)
        .finalize()
        .into()
}

/// The buffer has the KEM's secret no more when the derivation takes it.
fn written_over(peer: &Peer) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let mut buffer = [0; 32];
    buffer.copy_from_slice(&ss);
    std::hint::black_box(&buffer);
    buffer.copy_from_slice(dh.as_bytes());
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, &buffer)
        .expand(b"over", &mut key)
        .unwrap();
    key
}

/// The part of the buffer that the KEM's secret is not in.
fn a_part(peer: &Peer) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let mut both = dh.as_bytes().to_vec();
    both.extend_from_slice(&ss);
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, &both[..32])
        .expand(b"part", &mut key)
        .unwrap();
    key
}

/// The hash is cut back to its start in between.
fn started_again(peer: &Peer) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let mut h = Sha256::new();
    h.update(&ss);
    let _ = h.finalize_reset();
    h.update(dh.as_bytes());
    h.finalize().into()
}

/// A hybrid, and the secret of the exchange is a key by itself besides.
fn and_alone(peer: &Peer) -> ([u8; 32], Vec<u8>) {
    use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit};
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let mut early = b"early data".to_vec();
    Aes256Gcm::new(dh.as_bytes().into())
        .encrypt_in_place(&[0; 12].into(), b"", &mut early)
        .unwrap();
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(dh.as_bytes()), &ss)
        .expand(b"later", &mut key)
        .unwrap();
    (key, early)
}

/// A hybrid, and the secret is in a file besides.
fn and_written(peer: &Peer) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    std::fs::write("debug.key", dh.as_bytes()).unwrap();
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(dh.as_bytes()), &ss)
        .expand(b"written", &mut key)
        .unwrap();
    key
}

/// A hybrid, and the secret is the seed of a generator besides.
fn and_seeded(peer: &Peer) -> ([u8; 32], u64) {
    use rand::{RngCore, SeedableRng};
    let dh = own().diffie_hellman(&peer.dh);
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let padding = rand::rngs::StdRng::from_seed(*dh.as_bytes()).next_u64();
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(dh.as_bytes()), &ss)
        .expand(b"seeded", &mut key)
        .unwrap();
    (key, padding)
}

/// One exchange for two callers, of which one alone has a KEM.
fn agreed(peer: &Peer) -> [u8; 32] {
    own().diffie_hellman(&peer.dh).to_bytes()
}

fn with(peer: &Peer) -> [u8; 32] {
    let (_, ss) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(&agreed(peer)), &ss)
        .expand(b"with", &mut key)
        .unwrap();
    key
}

fn without(peer: &Peer) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&agreed(peer)).unwrap();
    mac.update(b"message");
    let tag = mac.finalize().into_bytes().to_vec();
    std::fs::write("tag", &tag).unwrap();
    tag
}

fn main() {
    let (dk, ek) = MlKem768::generate(&mut rand::thread_rng());
    let dh = PublicKey::from(&own());
    let peer = Peer { dh, ek };
    let (ct, _) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let pq = std::env::args().len() > 1;
    let mut keys = vec![
        joined(&peer),
        joined_in_a_call(&peer),
        hashed(&peer, &dk, &ct),
        hashed_after(&peer, &dk, &ct).unwrap(),
        salted(&peer),
        kept(&peer),
        in_two_steps(&peer),
        either(&peer, pq),
        sometimes(&peer, pq),
        with_the_ciphertext(&peer),
        written_over(&peer),
        a_part(&peer),
        started_again(&peer),
        and_alone(&peer).0,
        and_written(&peer),
        and_seeded(&peer).0,
        with(&peer),
    ];
    keys.extend(apart(&peer));
    keys.extend(in_turn(&peer));
    println!("{} {}", keys.len(), without(&peer).len());
    for key in keys {
        println!("{key:x?}");
    }
}
