//! A digest in the log: it is there to look an event up by, and asks nothing of the algorithm. What
//! else is done with the digest still counts, and so does what was digested.

use std::collections::HashMap;
use std::path::Path;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use hmac::{Hmac, Mac};
use log::Log;
use rand::RngCore;
use sha1::{Digest, Sha1};

type Id = [u8; 20];

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// --- Non-security

/// Only in the log, as a number and as text.
fn only_logged(text: &[u8]) {
    let id: Id = Sha1::digest(text).into();
    log::debug!("read {id:?}");
}

fn as_text(text: &[u8]) {
    let id = hex(&Sha1::digest(text));
    log::warn!(target: "names", "read {}", id);
}

/// The name of a file, and the key of a map, that are logged.
fn file(home: &Path, text: &[u8]) -> bool {
    let path = home.join(hex(&Sha1::digest(text)));
    log::trace!("looking for {}", path.display());
    path.exists()
}

fn key(text: &[u8], seen: &mut HashMap<Id, usize>) {
    let id: Id = Sha1::digest(text).into();
    if seen.insert(id, text.len()).is_some() {
        log::info!("{id:?} again");
    }
}

/// Given to the program's own logger, by the trait's name.
fn to_logger(text: &[u8], logger: &Lines) {
    let id: Id = Sha1::digest(text).into();
    logger.log(&log::Record::builder().args(format_args!("{id:?}")).build());
}

/// The same with tracing: in a message, in a field, in a span and written into one later.
fn event(text: &[u8]) {
    let id: Id = Sha1::digest(text).into();
    tracing::info!("read {id:?}");
}

fn field(text: &[u8]) {
    let id = hex(&Sha1::digest(text));
    tracing::debug!(name = id, size = text.len(), "read");
}

fn shown(text: &[u8]) {
    let id = hex(&Sha1::digest(text));
    tracing::warn!(parent: None, name = %id, "read");
}

fn span(text: &[u8]) -> usize {
    let id = hex(&Sha1::digest(text));
    let _in = tracing::info_span!("reading", name = ?id).entered();
    text.len()
}

fn later(text: &[u8]) {
    let span = tracing::info_span!("reading", name = tracing::field::Empty);
    let id = hex(&Sha1::digest(text));
    span.record("name", id.as_str());
}

// --- Undetermined

/// In the log, and what the program answers with.
fn answered(text: &[u8]) {
    let id: Id = Sha1::digest(text).into();
    log::info!("read {id:?}");
    println!("{id:?}");
}

/// A random number: who reads the log may be one it must not be told to.
fn drawn() {
    let mut id = [0; 16];
    rand::thread_rng().fill_bytes(&mut id);
    log::info!("session {id:?}");
}

/// A digest of a text that was encrypted.
fn of_secret(sealed: &[u8], key: &[u8; 32]) {
    let text = Aes256Gcm::new(key.into())
        .decrypt(&[1; 12].into(), sealed)
        .unwrap_or_default();
    log::info!("opened {:?}", Sha1::digest(&text));
}

/// Given to a trait of the program's that is named like that of the log, and is none.
mod own {
    pub trait Log {
        fn log(&self, id: &super::Id) -> bool;
    }

    pub struct Known(pub super::Id);

    impl Log for Known {
        fn log(&self, id: &super::Id) -> bool {
            self.0 == *id
        }
    }

    pub struct Any;

    impl Log for Any {
        fn log(&self, _: &super::Id) -> bool {
            true
        }
    }
}

fn to_own(text: &[u8], log: &dyn own::Log) -> bool {
    let id: Id = Sha1::digest(text).into();
    log.log(&id)
}

// --- Security

/// A key, though it is logged as well.
fn as_key(text: &[u8]) -> u8 {
    let id: Id = Sha1::digest(text).into();
    log::info!("with {id:?}");
    tracing::info!(id = ?id, "with");
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&id).unwrap();
    mac.update(text);
    mac.finalize().into_bytes()[0]
}

struct Lines;

impl Log for Lines {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        eprintln!("{} {}", record.level(), record.args());
    }

    fn flush(&self) {}
}

fn main() {
    log::set_logger(&Lines).unwrap();
    log::set_max_level(log::LevelFilter::Trace);
    let text = std::env::args().nth(1).unwrap().into_bytes();
    only_logged(&text);
    as_text(&text);
    println!("{}", file(Path::new("/tmp"), &text));
    let mut seen = HashMap::new();
    key(&text, &mut seen);
    key(&text, &mut seen);
    to_logger(&text, &Lines);
    event(&text);
    field(&text);
    shown(&text);
    println!("{}", span(&text));
    later(&text);
    answered(&text);
    drawn();
    of_secret(&text, &[7; 32]);
    let log: &dyn own::Log = if text.len() > 3 { &own::Known([0; 20]) } else { &own::Any };
    println!("{}", to_own(&text, log));
    println!("{}", as_key(&text));
}
