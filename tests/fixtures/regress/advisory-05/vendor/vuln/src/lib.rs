//! The package the advisories are of.

#[inline(never)]
pub fn in_lazy(x: u8) -> u8 {
    x.wrapping_add(1)
}

#[inline(never)]
pub fn in_table(x: u8) -> u8 {
    x.wrapping_add(2)
}

#[inline(never)]
pub fn in_unused(x: u8) -> u8 {
    x.wrapping_add(3)
}

#[inline(never)]
pub fn before_main(x: u8) -> u8 {
    x.wrapping_add(4)
}

#[inline(never)]
pub fn by_macro(x: u8) -> u8 {
    x.wrapping_add(5)
}

#[inline(never)]
pub fn in_debug(x: u8) -> u8 {
    x.wrapping_add(6)
}

#[inline(never)]
pub fn in_alloc(x: u8) -> u8 {
    x.wrapping_add(7)
}

#[inline(never)]
pub fn generic_lazy(x: u8) -> u8 {
    x.wrapping_add(8)
}

#[inline(never)]
pub fn generic_const(x: u8) -> u8 {
    x.wrapping_add(9)
}

#[inline(never)]
pub fn generic_local(x: u8) -> u8 {
    x.wrapping_add(10)
}

#[inline(never)]
pub fn generic_unused(x: u8) -> u8 {
    x.wrapping_add(13)
}

#[inline(never)]
pub fn in_thread(x: u8) -> u8 {
    x.wrapping_add(14)
}

#[inline(never)]
pub fn public_const(x: u8) -> u8 {
    x.wrapping_add(15)
}

#[inline(never)]
pub fn public_method(x: u8) -> u8 {
    x.wrapping_add(16)
}

#[inline(never)]
pub const fn called_once(x: u8) -> u8 {
    x + 17
}

#[inline(never)]
pub fn generic_drop(x: u8) -> u8 {
    x.wrapping_add(20)
}

#[inline(never)]
pub fn generic_shown(x: u8) -> u8 {
    x.wrapping_add(21)
}

#[inline(never)]
pub fn generic_method(x: u8) -> u8 {
    x.wrapping_add(22)
}

#[inline(never)]
pub fn generic_dyn(x: u8) -> u8 {
    x.wrapping_add(23)
}

#[inline(never)]
pub fn given_method(x: u8) -> u8 {
    x.wrapping_add(24)
}

#[inline(never)]
pub fn by_choice(x: u8) -> u8 {
    x.wrapping_add(25)
}
