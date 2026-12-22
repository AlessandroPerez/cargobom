//! What a walk says of the functions advisories name: reached, not reached, not decided.
use vuln::{Codec, Digest};

const DEBUG: bool = false;

fn run(j: &mut vuln::Jar) {
    j.add(vuln::behind(1))
}

#[allow(dead_code)]
fn never_called(t: linked::Thing) -> u32 {
    t.value()
}

fn main() {
    let mut j = vuln::Jar(vuln::reexported(1));
    run(&mut j);
    let a = vuln::Own.decode() + vuln::Default1.decode() + vuln::ShaA.digest();
    if DEBUG {
        vuln::dead(1);
    }
    let v: Vec<u32> = [1u32, 2].iter().map(vuln::as_value).collect();
    let t = std::thread::spawn(|| vuln::in_thread(3))
        .join()
        .unwrap_or(0);
    let _kept: Box<dyn vuln::Shown> = Box::new(vuln::Held);
    println!("{a} {} {v:?} {t} {}", vuln::TABLE, quiet::twice!(4));
    println!("{} {} {}", holds::MADE, shared::value(), copied::value());
    println!("{} {}", useslib::known(), env!("BUILT"));
}
