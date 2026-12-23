//! A dependency whose statics hold what it runs.
use std::sync::LazyLock;

static LAZY: LazyLock<u8> = LazyLock::new(|| vuln::in_lazy(1));

pub struct Table {
    pub run: fn(u8) -> u8,
}

static TABLE: Table = Table { run: vuln::in_table };
static OF_TABLE: &Table = &TABLE;

#[allow(dead_code)]
static UNUSED: LazyLock<u8> = LazyLock::new(|| vuln::in_unused(1));

thread_local! {
    static OF_THREAD: std::cell::Cell<fn(u8) -> u8> = const { std::cell::Cell::new(vuln::in_thread) };
}

pub fn thread(x: u8) -> u8 {
    OF_THREAD.with(|f| (f.get())(x))
}

pub fn lazy() -> u8 {
    *LAZY
}

pub fn table(x: u8) -> u8 {
    (OF_TABLE.run)(x)
}

pub struct Failed(pub u8);

impl std::fmt::Debug for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "failed: {}", vuln::in_debug(self.0))
    }
}
