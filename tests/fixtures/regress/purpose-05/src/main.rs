//! The digest that names a file, in programs that go on to read the file, and what the standard
//! library cannot do with a value it knows nothing of: the sides of a `Result`.

use std::fmt::Debug;
use std::fs;
use std::io::{Error, ErrorKind, Read, Result};
use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use sha1::{Digest, Sha1};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Non-security: the name, and what is in the file.
fn cached(home: &Path, start: &str) -> Option<i64> {
    let key = hex(&Sha1::digest(start.as_bytes()));
    let mut path = PathBuf::from(home);
    path.push(format!(".aws/sso/cache/{key}.json"));
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).ok()?).ok()?;
    json.get("expiresAt")?.as_i64()
}

/// Non-security: the same with the options of the file.
fn opened(home: &Path, start: &str) -> Option<i64> {
    let key = hex(&Sha1::digest(start.as_bytes()));
    let mut path = PathBuf::from(home);
    path.push(format!(".aws/sso/cache/{key}.json"));
    let json: serde_json::Value = serde_json::from_str(&read_file(&path).ok()?).ok()?;
    json.get("expiresAt")?.as_i64()
}

fn read_file<P: AsRef<Path> + Debug>(name: P) -> Result<String> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    let mut file = options.open(&name)?;
    let mut data = String::new();
    file.read_to_string(&mut data)?;
    Ok(data)
}

/// Undetermined: the same with the name in the log, which leaves the program.
fn logged(home: &Path, start: &str) -> Option<i64> {
    let key = hex(&Sha1::digest(start.as_bytes()));
    let path = home.join(format!("{key}.json"));
    log::trace!("Trying to read from {path:?}");
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).ok()?).ok()?;
    json.get("expiresAt")?.as_i64()
}

/// Non-security: a file is written beside it and takes the name.
fn renamed(home: &Path, start: &str) -> bool {
    let path = home.join(hex(&Sha1::digest(start.as_bytes())));
    if path.exists() {
        return true;
    }
    fs::write(home.join("new"), start).is_ok() && fs::rename(home.join("new"), &path).is_ok()
}

/// The name comes back from the file system, and is a key (undetermined).
fn come_back(home: &Path, start: &str) -> u8 {
    let path = home.join(hex(&Sha1::digest(start.as_bytes())));
    let _ = fs::write(&path, start);
    let full = fs::canonicalize(&path).unwrap_or_default();
    tag(full.as_os_str().as_encoded_bytes(), start.as_bytes())
}

/// The same with the name of a directory, which what is in it is found under.
fn listed(home: &Path, start: &str) -> u8 {
    let path = home.join(hex(&Sha1::digest(start.as_bytes())));
    let _ = fs::create_dir(&path);
    let mut all = 0;
    for entry in fs::read_dir(&path).into_iter().flatten().flatten() {
        all ^= tag(entry.path().as_os_str().as_encoded_bytes(), b"entry");
    }
    all
}

const HEXTABLE: &[char] = &[
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

/// Hexadecimal by a table.
fn by_table(slice: &[u8]) -> String {
    let mut dst = Vec::with_capacity(slice.len() * 2);
    for &v in slice {
        dst.push(HEXTABLE[(v >> 4) as usize] as u8);
        dst.push(HEXTABLE[(v & 0x0f) as usize] as u8);
    }
    String::from_utf8(dst).unwrap()
}

/// Non-security: which characters the name has depends on the digest.
fn tabled(home: &Path, start: &str) -> Option<i64> {
    let key = by_table(&Sha1::digest(start.as_bytes()));
    let path = home.join(format!("{key}.json"));
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).ok()?).ok()?;
    json.get("expiresAt")?.as_i64()
}

/// Non-security: the name is in the error too, which is dropped.
fn told(home: &Path, start: &str) -> Option<i64> {
    let key = hex(&Sha1::digest(start.as_bytes()));
    let path = home.join(format!("{key}.json"));
    let json: serde_json::Value = serde_json::from_str(&bounded(&path).ok()?).ok()?;
    json.get("expiresAt")?.as_i64()
}

fn bounded<P: AsRef<Path> + Debug>(name: P) -> Result<String> {
    let file = fs::File::open(name.as_ref())?;
    if !file.metadata()?.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("{name:?} is not a file"),
        ));
    }
    let mut out = String::new();
    let result = file.take(101).read_to_string(&mut out).and_then(|read| {
        if read as u64 > 100 {
            Err(Error::new(
                ErrorKind::InvalidData,
                format!("{name:?} is too large"),
            ))
        } else {
            Ok(())
        }
    });
    result.map(|()| out)
}

type Id = [u8; 20];

fn tag(key: &[u8], text: &[u8]) -> u8 {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
    mac.update(text);
    mac.finalize().into_bytes()[0]
}

fn wrong(text: &[u8]) -> std::result::Result<Vec<u8>, Id> {
    if text.len() > 3 {
        Err(Sha1::digest(text).into())
    } else {
        Ok(text.to_vec())
    }
}

/// Security: a key taken from the side of the error.
fn from_error(text: &[u8]) -> u8 {
    fs::write(hex(&wrong(text).err().unwrap()), text).unwrap();
    tag(&wrong(text).err().unwrap(), text)
}

/// Security: a key a closure makes of the error.
fn or_else(text: &[u8]) -> u8 {
    let key = wrong2(text).unwrap_or_else(|id| id.to_vec());
    fs::write(hex(&key), text).unwrap();
    tag(&key, text)
}

fn wrong2(text: &[u8]) -> std::result::Result<Vec<u8>, Id> {
    if text.len() > 5 {
        Err(Sha1::digest(text).into())
    } else {
        Ok(text.to_vec())
    }
}

/// A key written into what is given by reference, of a type `replace` does not know: that it is
/// one is not lost, but not certain either (undetermined).
fn replaced(text: &[u8]) -> u8 {
    let mut key: Id = [0; 20];
    let id: Id = Sha1::digest(text).into();
    fs::write(hex(&id), text).unwrap();
    let _ = std::mem::replace(&mut key, id);
    tag(&key, text)
}

/// The same with a closure that writes it into what the other side refers to.
fn through(text: &[u8]) -> u8 {
    let mut key: Id = [0; 20];
    let slot: std::result::Result<&mut Id, Error> = Ok(&mut key);
    let _ = slot.map(|k| *k = Sha1::digest(text).into());
    fs::write(hex(&key), text).unwrap();
    tag(&key, text)
}

/// The same with a key in an error the program made.
fn in_error(text: &[u8]) -> u8 {
    let id = hex(&Sha1::digest(text));
    fs::write(&id, text).unwrap();
    let e: Result<()> = Err(Error::other(id));
    tag(e.map(|()| 1).unwrap_err().to_string().as_bytes(), text)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    println!("{:?}", cached(Path::new(&args[1]), &args[2]));
    println!("{:?}", opened(Path::new(&args[1]), &args[2]));
    println!("{:?}", logged(Path::new(&args[1]), &args[2]));
    println!("{:?}", tabled(Path::new(&args[1]), &args[2]));
    println!("{:?}", told(Path::new(&args[1]), &args[2]));
    println!("{}", renamed(Path::new(&args[1]), &args[2]));
    println!("{}", come_back(Path::new(&args[1]), &args[2]));
    println!("{}", listed(Path::new(&args[1]), &args[2]));
    let text = args[2].as_bytes();
    println!(
        "{}",
        from_error(text) ^ or_else(text) ^ replaced(text) ^ through(text)
    );
    println!("{}", in_error(text));
}
