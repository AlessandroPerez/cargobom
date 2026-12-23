//! Digests that are the keys of a map and something else too, by a way that is easy to miss: none
//! is there for nothing but the map. `plain` and `awaited` are the ones that are.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use sha2::{Digest, Sha256};

type Id = [u8; 32];
type Seen = HashMap<Id, usize>;

fn plain(data: &[u8], seen: &mut Seen) {
    let id: Id = Sha256::digest(data).into();
    seen.insert(id, 1);
}

/// Returned by a closure the code calls itself.
fn by_closure(data: &[u8], seen: &mut Seen) {
    let make = |more: u8| -> Id {
        Sha256::new()
            .chain_update(data)
            .chain_update([more])
            .finalize()
            .into()
    };
    let id = make(1);
    seen.insert(id, 1);
    std::fs::write("closure", id).unwrap();
}

/// Written by a closure into what it is given.
fn into_argument(data: &[u8], seen: &mut Seen) {
    let fill = |to: &mut Id| *to = Sha256::digest(data).into();
    let mut id = [0; 32];
    fill(&mut id);
    seen.insert(id, 1);
    std::fs::write("argument", id).unwrap();
}

/// Given to a callback behind a trait object, and to one behind a pointer.
fn to_object(data: &[u8], seen: &mut Seen, then: &dyn Fn(&Id)) {
    let id: Id = Sha256::digest(data).into();
    seen.insert(id, 1);
    then(&id);
}

fn to_pointer(data: &[u8], seen: &mut Seen, then: fn(&Id)) {
    let id: Id = Sha256::digest(data).into();
    seen.insert(id, 1);
    then(&id);
}

fn each_to_pointer(data: &[u8], seen: &mut Seen, then: fn(Id)) {
    let id: Id = Sha256::digest(data).into();
    seen.insert(id, 1);
    Some(id).into_iter().for_each(then);
}

/// Written out when it is dropped.
struct Logged(Id);

impl Drop for Logged {
    fn drop(&mut self) {
        std::fs::write("dropped", self.0).unwrap();
    }
}

fn dropped(data: &[u8], seen: &mut Seen) {
    let id = Logged(Sha256::digest(data).into());
    seen.insert(id.0, 1);
}

/// Kept in a thread's own storage.
thread_local! {
    static LAST: RefCell<Id> = const { RefCell::new([0; 32]) };
}

fn in_thread(data: &[u8], seen: &mut Seen) {
    let id: Id = Sha256::digest(data).into();
    seen.insert(id, 1);
    LAST.with(|l| *l.borrow_mut() = id);
}

/// Made by an iterator and by a `Display` of the program's, which the standard library calls.
struct Ids<'a>(std::slice::Iter<'a, Vec<u8>>, &'a mut Seen);

impl Iterator for Ids<'_> {
    type Item = Id;

    fn next(&mut self) -> Option<Id> {
        let id: Id = Sha256::digest(self.0.next()?).into();
        self.1.insert(id, 1);
        Some(id)
    }
}

struct Shown<'a>(&'a [u8], &'a Mutex<Seen>);

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id: Id = Sha256::digest(self.0).into();
        self.1.lock().unwrap().insert(id, 1);
        write!(f, "{id:?}")
    }
}

/// Behind a lock two owners share: written by one, read by the other.
fn shared(data: &[u8], seen: &mut Seen) {
    let one = Arc::new(Mutex::new([0u8; 32]));
    let other = Arc::clone(&one);
    let id: Id = Sha256::digest(data).into();
    seen.insert(id, 1);
    *one.lock().unwrap() = id;
    std::fs::write("shared", *other.lock().unwrap()).unwrap();
}

/// Read through a pointer cast to another type.
#[repr(C)]
struct Two {
    first: Id,
    second: u64,
}

fn through_cast(data: &[u8], seen: &mut Seen) {
    let two = Two {
        second: data.len() as u64,
        first: Sha256::digest(data).into(),
    };
    seen.insert(two.first, two.second as usize);
    let bytes = unsafe { &*(&raw const two).cast::<[u8; 40]>() };
    std::fs::write("cast", bytes).unwrap();
}

/// Awaited: the first is a map's key alone, though its function encrypts something else; the
/// second is written out by the function that awaits it.
async fn awaited(data: &[u8], key: &Id, seen: &mut Seen) -> Vec<u8> {
    let id = digest_of(data).await;
    let sealed = Aes256Gcm::new(key.into())
        .encrypt(&[1; 12].into(), data)
        .unwrap();
    std::future::ready(()).await;
    seen.insert(id, 1);
    sealed
}

async fn digest_of(data: &[u8]) -> Id {
    std::future::ready(()).await;
    Sha256::digest(data).into()
}

async fn awaited_and_written(data: &[u8], seen: &mut Seen) {
    let id = other_digest_of(data).await;
    seen.insert(id, 1);
    std::future::ready(()).await;
    std::fs::write("awaited", id).unwrap();
}

async fn other_digest_of(data: &[u8]) -> Id {
    Sha256::digest(data).into()
}

/// Returned by an `async` closure, and written out by who calls it.
async fn by_async_closure(data: &[u8], seen: &mut Seen) {
    let digest = async |more: &[u8]| -> Id { Sha256::digest([data, more].concat()).into() };
    let id = digest(b"more").await;
    seen.insert(id, 1);
    std::fs::write("async closure", id).unwrap();
}

/// The same, where it is only a map's key.
async fn key_by_async_closure(data: &[u8], seen: &mut Seen) {
    let digest = async |more: &[u8]| -> Id { Sha256::digest([data, more].concat()).into() };
    seen.insert(digest(b"key").await, 1);
}

fn run<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(r) = f.as_mut().poll(&mut cx) {
            return r;
        }
    }
}

fn main() {
    let data = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let mut seen = Seen::new();
    plain(&data, &mut seen);
    by_closure(&data, &mut seen);
    into_argument(&data, &mut seen);
    to_object(&data, &mut seen, &|id| println!("{id:?}"));
    to_pointer(&data, &mut seen, |id| println!("{id:?}"));
    each_to_pointer(&data, &mut seen, |id| println!("{id:?}"));
    dropped(&data, &mut seen);
    in_thread(&data, &mut seen);
    let mut listed = Seen::new();
    let all: Vec<Id> = Ids([data.clone()].iter(), &mut listed).collect();
    println!("{all:?}");
    let locked = Mutex::new(Seen::new());
    println!("{}", Shown(&data, &locked));
    shared(&data, &mut seen);
    through_cast(&data, &mut seen);
    println!("{}", run(awaited(&data, &[3; 32], &mut seen)).len());
    run(awaited_and_written(&data, &mut seen));
    run(by_async_closure(&data, &mut seen));
    run(key_by_async_closure(&data, &mut seen));
    println!("{} {:?}", seen.len(), LAST.with(|l| *l.borrow()));
}
