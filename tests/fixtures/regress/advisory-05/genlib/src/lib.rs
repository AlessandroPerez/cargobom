//! A library whose functions are generic: no instance of them is in its own build.
use std::sync::LazyLock;

static LAZY: LazyLock<u8> = LazyLock::new(|| vuln::generic_lazy(1));

const RUN: fn(u8) -> u8 = vuln::generic_const;

thread_local! {
    static LOCAL: u8 = vuln::generic_local(1);
}

const ONCE: u8 = vuln::called_once(1);

#[allow(dead_code)]
static UNUSED: LazyLock<u8> = LazyLock::new(|| vuln::generic_unused(1));

pub const PUBLIC: fn(u8) -> u8 = vuln::public_const;

pub use runs::Given;

pub struct Table {
    run: &'static (dyn Fn(u8) -> u8 + Sync),
}

impl Table {
    pub const HELD: Table = Table {
        run: &|x| vuln::public_method(x),
    };
}

fn first(b: &[u8]) -> u8 {
    b.first().copied().unwrap_or(0)
}

pub fn lazy<T: AsRef<[u8]>>(t: T) -> u8 {
    first(t.as_ref()).wrapping_add(*LAZY)
}

pub fn constant<T: AsRef<[u8]>>(t: T) -> u8 {
    RUN(first(t.as_ref())).wrapping_add(ONCE)
}

pub fn local<T: AsRef<[u8]>>(t: T) -> u8 {
    LOCAL.with(|l| first(t.as_ref()).wrapping_add(*l))
}

pub fn table<T: AsRef<[u8]>>(g: &Table, t: T) -> u8 {
    (g.run)(first(t.as_ref()))
}

pub fn guarded<T: AsRef<[u8]>>(t: T) -> u8 {
    let _guard = runs::Guard;
    first(t.as_ref())
}

pub fn shown<T: AsRef<[u8]>>(t: T) -> String {
    runs::Shown(first(t.as_ref())).to_string()
}

pub fn method<T: AsRef<[u8]>>(t: T) -> u8 {
    runs::run(&runs::Mine, first(t.as_ref()))
}

pub fn object<T: AsRef<[u8]>>(t: T) -> u8 {
    let w: Box<dyn runs::Works> = Box::new(runs::Worker);
    w.works(first(t.as_ref()))
}
