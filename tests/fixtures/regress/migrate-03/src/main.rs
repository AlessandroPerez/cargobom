//! Calls each function of `mixer`; the cases are there.
fn main() {
    let peer = mixer::peer();
    let mut out = Vec::new();
    out.extend(mixer::mixed_in_a_helper(&peer));
    out.extend(mixer::mixed_in_a_closure(&peer));
    out.extend(mixer::mixed_and_alone(&peer));
    out.extend(mixer::only_the_old(&peer));
    println!("{}", mixer::counted(&peer));
    std::fs::write("out", out).unwrap();
}
