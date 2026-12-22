//! A dependency only code that never runs names.
pub struct Thing(pub u32);

impl Thing {
    pub fn value(&self) -> u32 {
        self.0
    }
}
