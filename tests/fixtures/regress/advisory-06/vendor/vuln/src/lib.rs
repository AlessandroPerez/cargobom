//! The package the advisories are of.

#[inline(never)]
pub fn generic_object(x: u8) -> u8 {
    x.wrapping_add(11)
}

#[inline(never)]
pub fn generic_chosen(x: u8) -> u8 {
    x.wrapping_add(12)
}

#[inline(never)]
pub fn unused(x: u8) -> u8 {
    x
}
