//! A library whose generic code runs what a constant of a trait is for the type its users choose.
trait Runs: Sync {
    fn runs(&self, x: u8) -> u8;
}

struct Does;

impl Runs for Does {
    fn runs(&self, x: u8) -> u8 {
        vuln::generic_object(x)
    }
}

const OBJECT: &dyn Runs = &Does;

pub trait Kind {
    const RUN: fn(u8) -> u8;
}

pub struct One;

impl Kind for One {
    const RUN: fn(u8) -> u8 = vuln::generic_chosen;
}

pub fn object<T: AsRef<[u8]>>(t: T) -> u8 {
    OBJECT.runs(t.as_ref().len() as u8)
}

pub fn chosen<K: Kind>(x: u8) -> u8 {
    (K::RUN)(x)
}
