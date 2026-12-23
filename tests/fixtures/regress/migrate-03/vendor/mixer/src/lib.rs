//! Each function makes its own exchange, and what is done with its secret is in this package's
//! own functions.
use kem::Encapsulate;
use ml_kem::{KemCore, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub type Ek = <MlKem768 as KemCore>::EncapsulationKey;

pub struct Peer {
    pub dh: PublicKey,
    pub ek: Ek,
}

pub fn peer() -> Peer {
    let mut rng = rand::thread_rng();
    Peer {
        dh: PublicKey::from(&own()),
        ek: MlKem768::generate(&mut rng).1,
    }
}

fn own() -> StaticSecret {
    StaticSecret::random_from_rng(rand::thread_rng())
}

/// A hash of both.
fn combined(pq: &[u8], dh: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(pq);
    h.update(dh);
    h.finalize().into()
}

fn alone(dh: &[u8]) -> [u8; 32] {
    Sha256::digest(dh).into()
}

/// Named as a hash's function is, and none.
struct Count(usize);

impl Count {
    fn update(&mut self, data: &[u8]) {
        self.0 += data.len();
    }
}

// --- A hybrid

pub fn mixed_in_a_helper(peer: &Peer) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, pq) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    combined(&pq, dh.as_bytes())
}

// --- Not known

/// By a closure that the standard library runs: what else it does with it is not certain.
pub fn mixed_in_a_closure(peer: &Peer) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, pq) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    Some(dh).map(|dh| combined(&pq, dh.as_bytes())).unwrap()
}

/// Hashed without the KEM's as well, which the search for the KEM's might have missed.
pub fn mixed_and_alone(peer: &Peer) -> [u8; 32] {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, pq) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    std::fs::write("old", alone(dh.as_bytes())).unwrap();
    combined(&pq, dh.as_bytes())
}

// --- None

/// What takes both is no hash.
pub fn counted(peer: &Peer) -> usize {
    let dh = own().diffie_hellman(&peer.dh);
    let (_, pq) = peer.ek.encapsulate(&mut rand::thread_rng()).unwrap();
    let mut count = Count(0);
    count.update(&pq);
    count.update(dh.as_bytes());
    count.0
}

pub fn only_the_old(peer: &Peer) -> [u8; 32] {
    alone(own().diffie_hellman(&peer.dh).as_bytes())
}
