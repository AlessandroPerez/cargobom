//! A package none of whose functions the program runs: only what its macro writes.
pub fn never() -> u32 {
    7
}

#[macro_export]
macro_rules! twice {
    ($e:expr) => {
        $e * 2
    };
}
