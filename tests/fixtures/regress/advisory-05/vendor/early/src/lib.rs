//! A dependency with code that runs before `main`, and the program's allocator.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU8, Ordering};

pub static SEEN: AtomicU8 = AtomicU8::new(0);

extern "C" fn at_start() {
    SEEN.fetch_add(vuln::before_main(1), Ordering::Relaxed);
}

#[used]
#[link_section = ".init_array"]
static AT_START: extern "C" fn() = at_start;

// (the macros of the `ctor` crate hand each other the next one to invoke, as a path)
macro_rules! step {
    ( $next:path, $used:tt, $body:expr ) => {
        $next!(@write $used, $body);
    };
    ( @write (#[$used:meta]), $body:expr ) => {
        const _: () = {
            #[$used]
            #[link_section = ".init_array"]
            static WRITTEN: extern "C" fn() = {
                extern "C" fn run() {
                    SEEN.fetch_add($body, Ordering::Relaxed);
                }
                run
            };
        };
    };
}

macro_rules! constructor {
    ( $body:expr ) => {
        step!(step, (#[used]), $body);
    };
}

constructor!(vuln::by_macro(1));

pub struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        SEEN.fetch_add(vuln::in_alloc(0), Ordering::Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;
