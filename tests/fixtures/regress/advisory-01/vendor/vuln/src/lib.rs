mod inner {
    pub fn reexported(x: u32) -> u32 {
        x + 1
    }

    pub fn behind(x: u32) -> u32 {
        deep(x)
    }

    fn deep(x: u32) -> u32 {
        x + 2
    }

    pub struct Jar(pub u32);

    impl Jar {
        pub fn add(&mut self, x: u32) {
            self.0 += x
        }

        pub fn never(&self) -> u32 {
            self.0
        }
    }
}

pub use inner::{behind, reexported, Jar};

pub type Alias = inner::Jar;

pub fn unused(x: u32) -> u32 {
    x
}

pub trait Codec {
    fn decode(&self) -> u32 {
        1
    }
    fn encode(&self) -> u32;
}

pub struct Own;
pub struct Default1;
pub struct Default2;

impl Codec for Own {
    fn decode(&self) -> u32 {
        2
    }
    fn encode(&self) -> u32 {
        3
    }
}

impl Codec for Default1 {
    fn encode(&self) -> u32 {
        4
    }
}

impl Codec for Default2 {
    fn encode(&self) -> u32 {
        5
    }
}

pub trait Marker {
    const N: u32;
}

pub trait Digest {
    fn digest(&self) -> u32;
}

impl<T: Marker> Digest for T {
    fn digest(&self) -> u32 {
        T::N
    }
}

pub struct ShaA;
pub struct ShaB;

impl Marker for ShaA {
    const N: u32 = 1;
}

impl Marker for ShaB {
    const N: u32 = 2;
}

pub const fn table(x: u32) -> u32 {
    x * 3
}

pub const TABLE: u32 = table(4);

pub const fn for_a_static(x: u32) -> u32 {
    x * 5
}

pub fn dead(x: u32) -> u32 {
    x
}

pub fn in_thread(x: u32) -> u32 {
    x
}

pub trait Shown {
    fn show(&self) -> u32;
}

pub struct Held;

impl Shown for Held {
    fn show(&self) -> u32 {
        held(6)
    }
}

pub fn held(x: u32) -> u32 {
    x
}

pub fn as_value(x: &u32) -> u32 {
    *x
}
