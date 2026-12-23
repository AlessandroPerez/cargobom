//! A dependency that runs what it is given.
pub trait Runs {
    fn runs(&self, x: u8) -> u8;
}

pub fn run<R: Runs>(r: &R, x: u8) -> u8 {
    r.runs(x)
}

/// A type the library gives its users.
pub struct Given;

impl Given {
    pub fn go(&self, x: u8) -> u8 {
        vuln::given_method(x)
    }
}

/// A type only a user of this package names.
pub struct Other;

impl Runs for Other {
    fn runs(&self, x: u8) -> u8 {
        vuln::by_choice(x)
    }
}

pub struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        vuln::generic_drop(1);
    }
}

pub struct Shown(pub u8);

impl std::fmt::Display for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", vuln::generic_shown(self.0))
    }
}

pub struct Mine;

impl Runs for Mine {
    fn runs(&self, x: u8) -> u8 {
        vuln::generic_method(x)
    }
}

pub trait Works {
    fn works(&self, x: u8) -> u8;
}

pub struct Worker;

impl Works for Worker {
    fn works(&self, x: u8) -> u8 {
        vuln::generic_dyn(x)
    }
}
