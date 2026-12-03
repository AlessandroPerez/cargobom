//! Assets: their kinds, the merge of less specific names, the packages providing them.

use super::*;

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Call => "call",
            Kind::Instantiation => "instantiation",
            Kind::Static => "static",
            Kind::ViaStatic => "via-static",
            Kind::Component => "component",
        }
    }
}
impl Asset {
    /// An operation's asset whose algorithm the analysis does not find (not key material of
    /// no single family: `DecodingKey::from_jwk`'s).
    pub fn unresolved(&self) -> bool {
        self.name == UNKNOWN && self.algo.family.is_empty() && self.algo.material.is_none()
    }

    pub fn reachable(&self) -> bool {
        self.occurrences.iter().any(|o| o.tier == Tier::Reachable)
    }

    /// The uses the program makes of the asset: those seen at reachable occurrences when the
    /// asset is reachable (code that only exists in a dependency is not the program's use),
    /// else those seen anywhere.
    pub fn observed_functions(&self) -> BTreeSet<String> {
        let reachable = self.reachable();
        self.occurrences
            .iter()
            .filter(|o| !reachable || o.tier == Tier::Reachable)
            .filter_map(|o| o.function.as_deref())
            // `encrypt or decrypt`: the asset is used for either
            .flat_map(|f| f.split(" or ").map(str::to_string))
            .collect()
    }
}
/// The backend package a protocol crate's path names, by its `backends` (feature -> package):
/// rustls's `crypto::ring::default_provider`, `crypto::aws_lc_rs::tls13::TLS13_AES_128_GCM_SHA256`.
pub(super) fn backend_in_path<'a>(
    path: &str,
    backends: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    backends
        .iter()
        .find(|(feature, _)| path.contains(&format!("::{feature}::")))
        .map(|(_, package)| package.as_str())
}
/// One use found twice on a line, once with run-time parameters unresolved (`Argon2` from
/// `hash_password`) and once resolved (`Argon2id-19456-2-1` from `Argon2::default()`): the
/// resolved name keeps the occurrence, and the use.
pub(super) fn merge_less_specific(assets: &mut BTreeMap<String, Asset>) {
    let keys: Vec<String> = assets.keys().cloned().collect();
    for general in &keys {
        for specific in &keys {
            let (g, s) = (&assets[general], &assets[specific]);
            // `PBKDF2-SHA-256` -> `PBKDF2-SHA-256-1000-32`, the family name `Argon2` ->
            // `Argon2id-19456-2-1`: a prefix ending at a part boundary (not `PBKDF2-SHA-256-1000`
            // -> `PBKDF2-SHA-256-10000-32`), same family and primitive (the QUIC
            // header-protection `AES-128`, a block cipher, never merges into `AES-128-GCM`),
            // algorithms only
            let boundary = s.name.starts_with(&format!("{}-", g.name))
                || (g.name == g.algo.family && s.name.starts_with(&g.name));
            if general == specific
                || !boundary
                || g.algo.family != s.algo.family
                || g.algo.primitive != s.algo.primitive
                || g.algo.material.is_some()
                || s.algo.material.is_some()
            {
                continue;
            }
            let from_general = assets[general].occurrences.clone();
            let mut merged = Vec::new();
            {
                let s = assets.get_mut(specific).unwrap();
                for g in from_general {
                    if g.detail.iter().any(|d| d.ends_with(OWN_PARAMS)) {
                        continue;
                    }
                    // two parts of one asset are two algorithms: the BLAKE2b of an Argon2 tag of
                    // unknown length is not the BLAKE2b-512 of its H0
                    let parts = |o: &Occurrence| {
                        o.kind == Kind::Component
                            && g.kind == Kind::Component
                            && o.detail == g.detail
                    };
                    // (of the same function: at one line of generic code, the `AES-128` an
                    // instance for a CBC wrapper asks its key size of is not a less specific
                    // view of the `AES-128-CTR` another instance asks there)
                    let item = |o: &Occurrence| {
                        let mut t = o.owner.as_str();
                        while let Some(i) = t.rfind("::{closure#") {
                            t = &t[..i];
                        }
                        t.to_string()
                    };
                    if let Some(o) = s.occurrences.iter_mut().find(|o| {
                        o.location == g.location
                            && o.line == g.line
                            && !parts(o)
                            && item(o) == item(&g)
                    }) {
                        if o.function.is_none() {
                            o.function = g.function;
                        }
                        o.artifacts.extend(g.artifacts);
                        // (the calls it stood for are accounted for by the one it merges into)
                        o.merged.push((g.line, g.offset, g.calls));
                        o.merged.extend(g.merged);
                        o.named.extend(g.named);
                        o.held.extend(g.held);
                        o.via_all.extend(g.via_all);
                        for d in g.detail {
                            // (where a macro writes the merged call says whose code it is: the
                            // occurrence's own record is of its own symbol)
                            let d = match d.strip_prefix("expanded from ") {
                                Some(at) if g.symbol != o.symbol => {
                                    format!("expanded `{}` from {at}", g.symbol)
                                }
                                _ => d,
                            };
                            if !o.detail.contains(&d) {
                                o.detail.push(d);
                            }
                        }
                        for p in g.provenance {
                            if !o.provenance.contains(&p) {
                                o.provenance.push(p);
                            }
                        }
                        merged.push((g.location, g.line, g.offset, g.symbol));
                    }
                }
            }
            // only the occurrences merged: another on the line (`Argon2::from(Params::default())
            // .verify_password(..)`, a call naming its own parameters) stays
            let g = assets.get_mut(general).unwrap();
            g.occurrences.retain(|o| {
                !merged.contains(&(o.location.clone(), o.line, o.offset, o.symbol.clone()))
            });
            // (what the less specific name is made of, the more specific one is made of: the
            // HMAC-SHA-512 of ring's `PBKDF2_HMAC_SHA512` descriptor is that of the
            // `PBKDF2-SHA-512-100000-32` its call names)
            if !merged.is_empty() {
                let parts = g.components.clone();
                assets.get_mut(specific).unwrap().components.extend(parts);
            }
        }
    }
    assets.retain(|_, a| !a.occurrences.is_empty());
}
/// A block cipher chosen as a generic function's type argument is an asset of its own where the
/// function uses it as one. Where every algorithm the instance leads to takes it as the cipher
/// of a mode or an AEAD (pkcs5's `cbc_encrypt::<aes::Aes128Enc>`, whose body builds a
/// `cbc::Encryptor<C>`), the choice is that algorithm's: the instantiation is cited for it, and
/// no bare `AES-128` is reported that the build never runs. "Leads to" is what the occurrences
/// say: those instantiated through that call. An instance that leads to the cipher itself, to
/// an asset it is a component of, or to nothing the knowledge base names keeps its occurrence.
pub(super) fn instantiated_in_a_mode(assets: &mut BTreeMap<String, Asset>) {
    // (the same cipher, by family and parameter set, with a mode or as another primitive's part)
    let in_a_mode = |a: &Algo, b: &Algo| {
        a.material.is_none()
            && b.material.is_none()
            && a.mode.is_none()
            && a.family == b.family
            && a.parameter_set.is_some()
            && a.parameter_set == b.parameter_set
            && (b.mode.is_some() || b.primitive != a.primitive)
    };
    let mut moves: Vec<(String, Occurrence, Vec<String>)> = Vec::new();
    for (key, a) in assets.iter() {
        for o in a
            .occurrences
            .iter()
            .filter(|o| o.kind == Kind::Instantiation)
        {
            let at = (o.location.clone(), o.line, o.offset);
            let led: Vec<&Asset> = assets
                .values()
                .filter(|b| b.occurrences.iter().any(|x| x.via_all.contains(&at)))
                .collect();
            if led
                .iter()
                .any(|b| b.key == *key || b.components.contains(key))
            {
                continue;
            }
            let to: Vec<String> = led
                .iter()
                .filter(|b| in_a_mode(&a.algo, &b.algo))
                .map(|b| b.key.clone())
                .collect();
            if !to.is_empty() {
                moves.push((key.clone(), o.clone(), to));
            }
        }
    }
    for (from, occ, to) in moves {
        let same = |o: &Occurrence| {
            o.location == occ.location
                && o.line == occ.line
                && o.offset == occ.offset
                && o.symbol == occ.symbol
        };
        if let Some(a) = assets.get_mut(&from) {
            a.occurrences
                .retain(|o| !(o.kind == Kind::Instantiation && same(o)));
        }
        for k in to {
            if let Some(b) = assets.get_mut(&k)
                && !b.occurrences.iter().any(same)
            {
                b.occurrences.push(occ.clone());
            }
        }
    }
    assets.retain(|_, a| !a.occurrences.is_empty());
}
/// `micro::seal::<aes_gcm::AesGcm<aes_gcm::aes::Aes256, ..>>` -> `micro::seal::<..>`, for
/// human-readable context; the full instance stays in the facts. Only a path's generic
/// arguments are elided, the item's name is kept (`ConnectorBuilder::<WantsTlsConfig>::
/// with_native_roots` -> `ConnectorBuilder::<..>::with_native_roots`), and so are the types of
/// a qualified segment (`<impl Paseto<'_, V4, Public>>::try_sign`).
pub(super) fn short(name: &str) -> String {
    // (its length as the document names it: an identity in it, `rcbom_facts::alias`, is not
    // shown)
    if rcbom_facts::real(name).len() <= 60 {
        return name.to_string();
    }
    let mut out = String::new();
    // nesting inside elided arguments
    let mut skip = 0usize;
    let mut prev = None;
    for (i, c) in name.char_indices() {
        if skip > 0 {
            match c {
                '<' => skip += 1,
                // not the arrow of a function type (`fn(&[u8]) -> Vec<u8>`)
                '>' if prev != Some('-') => skip -= 1,
                _ => {}
            }
            if skip == 0 {
                out.push_str("..>");
            }
        } else {
            out.push(c);
            // the generic arguments of a path (`seal::<..>`, `ConnectorBuilder::<..>`); a type's
            // in a qualified segment (`<KeyPair as TryFrom<&PrivateKeyDer<'_>>>`, `<impl
            // Paseto<'_, V4, Public>>`) tell impls apart, and stay
            if c == '<' && prev == Some(':') && !name[i + 1..].starts_with("impl ") {
                skip = 1;
            }
        }
        prev = Some(c);
    }
    out
}
/// The crates of the ADTs a type tree names (`OsRng` in `generate_nonce::<OsRng>`).
pub(super) fn adt_crates<'a>(t: &'a rcbom_facts::TyTree, out: &mut Vec<&'a rcbom_facts::CrateRef>) {
    use rcbom_facts::TyTree;
    match t {
        TyTree::Adt { krate, args, .. } => {
            out.push(krate);
            args.iter().for_each(|a| adt_crates(a, out));
        }
        TyTree::Ref(t) | TyTree::Slice(t) | TyTree::Array(t, _) => adt_crates(t, out),
        TyTree::Tuple(ts) => ts.iter().for_each(|a| adt_crates(a, out)),
        _ => {}
    }
}
