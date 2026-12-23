fn main() -> Result<(), keeps::Failed> {
    let seen = early::SEEN.load(std::sync::atomic::Ordering::Relaxed);
    let n = keeps::lazy()
        .wrapping_add(keeps::table(seen))
        .wrapping_add(keeps::thread(seen));
    println!("{n}");
    if n == 0 {
        return Err(keeps::Failed(n));
    }
    Ok(())
}
