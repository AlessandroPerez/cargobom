fn main() {
    // one package compiled twice: for the program, and for this script
    println!("cargo:rustc-env=PROBE_KEY_BYTES={}", old::key().len());
}
