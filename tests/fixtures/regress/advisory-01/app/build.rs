fn main() {
    println!("cargo:rustc-env=BUILT={}", builds::value());
}
