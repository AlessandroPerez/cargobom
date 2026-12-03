use ring::digest;

fn main() {
    let data = b"some data";
    // what each version's `alg` returns
    println!("{:?}", digest::digest(old::alg(), data));
    println!("{:?}", digest::digest(new::alg(), data));
    // what each version's `with` is given
    println!("{:?}", old::with(&digest::SHA256, data));
    println!("{:?}", new::with(&digest::SHA384, data));
    // what each version's `Kept` holds
    println!("{:?}", digest::digest(old::kept().alg, data));
    println!("{:?}", digest::digest(new::kept().alg, data));
    println!("{:?}", old::only_old(data));
}
