//! Calls each function of `sealer`; the cases are there.
fn main() {
    let data = std::env::args().next().unwrap().into_bytes();
    println!("{}", sealer::found_by(&data));
    println!("{}", sealer::found_by_in_a_closure(&data));
    let mut out = sealer::key_in_a_helper(&data);
    out.extend(sealer::key_in_a_closure(&data));
    out.extend(sealer::key_in_a_function_by_name(&data));
    sealer::key_when_dropped(&data);
    out.push(sealer::key_when_shown(&data) as u8);
    out.extend(sealer::key_of_an_iterator(&data));
    std::fs::write("out", out).unwrap();
}
