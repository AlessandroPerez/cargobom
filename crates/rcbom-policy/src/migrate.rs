//! What is left to do for each use of public-key cryptography that a quantum computer breaks,
//! and who can do it: the program's authors, in their own code or in how a dependency is built,
//! or somebody else first. The CBOM is all that is read of the program; what its dependencies
//! offer is the knowledge base's (`[[offer]]`).
//!
//! That nothing is left to do is said only where the CBOM shows it: a post-quantum algorithm is
//! reached in the dependency's own code, and the knowledge base says that the two sides of a
//! connection agree on it by themselves; or the secret of an exchange is only used together with
//! that of a post-quantum KEM (`hybrid: yes`). A post-quantum algorithm that is merely there,
//! beside the one a use names, may protect something else, and is for a person to look at.

use crate::facts::{Asset, Cbom, Package, Use};
use crate::report::{cell, location, place};
use rcbom_kb::{Kb, OfferEntry};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// What is to be done, what the program's authors can do themselves first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    ChangeCode,
    Configure,
    Update,
    Look,
    Others,
    Nothing,
}

const STEPS: [(Step, &str, &str); 6] = [
    (
        Step::ChangeCode,
        "Change the program's own code",
        "The program itself calls the algorithm",
    ),
    (
        Step::Configure,
        "Configure a dependency",
        "The version in the build offers a post-quantum algorithm that is not in use",
    ),
    (
        Step::Update,
        "Update a dependency",
        "A later version offers a post-quantum algorithm",
    ),
    (
        Step::Look,
        "For a person to look at",
        "A post-quantum algorithm is there too, and the CBOM does not say whether it already \
         protects the same thing",
    ),
    (
        Step::Others,
        "Depends on others",
        "The program's authors cannot do it alone: they can ask the dependency's, or replace it",
    ),
    (
        Step::Nothing,
        "Nothing to do now",
        "A post-quantum algorithm protects the same thing already, or does wherever the other \
         side has one",
    ),
];

impl Step {
    fn id(self) -> &'static str {
        match self {
            Step::ChangeCode => "change-code",
            Step::Configure => "configure-dependency",
            Step::Update => "update-dependency",
            Step::Look => "look",
            Step::Others => "depends-on-others",
            Step::Nothing => "nothing",
        }
    }
}

/// What the algorithm protects, which says how soon it has to go.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Key establishment and encryption: what is sent today can be kept, and read later.
    Secrecy,
    /// Signatures: they have to hold on the day they are checked.
    Signature,
}

impl Kind {
    fn of(primitive: &str) -> Option<Kind> {
        match primitive {
            "key-agree" | "kem" | "pke" => Some(Kind::Secrecy),
            "signature" => Some(Kind::Signature),
            _ => None,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Kind::Secrecy => "Key establishment and encryption: first",
            Kind::Signature => "Signatures: next",
        }
    }

    fn id(self) -> &'static str {
        match self {
            Kind::Secrecy => "secrecy",
            Kind::Signature => "signature",
        }
    }
}

/// The uses of one algorithm in the code of one package, for which the same is to be done.
pub struct Item<'a> {
    pub step: Step,
    pub kind: Kind,
    pub asset: &'a Asset,
    /// The dependency whose code it is in (`rustls 0.23.46`); None for the program's own.
    pub package: Option<String>,
    /// How the dependency came into the build: `xh -> reqwest -> rustls`.
    pub through: Option<String>,
    pub uses: Vec<&'a Use>,
    /// What to do, or what is there to look at.
    pub what: String,
    /// Where the knowledge base has it from.
    pub source: Option<&'a str>,
}

/// The post-quantum algorithms in the code of one package: those reached, and the others.
type Beside<'a> = (BTreeSet<&'a str>, BTreeSet<&'a str>);

/// A package (None: the program itself), what to do, and where that is from.
type Entry<'a> = (Option<&'a str>, &'a str, Option<&'a str>);

pub struct Migration<'a> {
    pub items: Vec<Item<'a>>,
    /// Uses of such algorithms that the program does not reach.
    pub not_reached: usize,
    /// Uses that may be of one, for all the CBOM says: an unknown algorithm.
    pub unknown: Vec<(&'a Asset, &'a Use)>,
    /// The post-quantum algorithms the program reaches.
    pub there: BTreeSet<&'a str>,
}

fn sentence(names: &BTreeSet<&str>) -> String {
    let names: Vec<&str> = names.iter().copied().collect();
    names.join(", ")
}

impl<'a> Migration<'a> {
    pub fn of(cbom: &'a Cbom, kb: &'a Kb) -> Migration<'a> {
        // the post-quantum algorithms, by whose code uses them, and whether the program gets there
        let mut offered: BTreeMap<(Option<&str>, Kind), Beside> = BTreeMap::new();
        let mut there = BTreeSet::new();
        for a in &cbom.assets {
            let Some(kind) = Kind::of(a.primitive()).filter(|_| a.post_quantum()) else {
                continue;
            };
            for u in &a.uses {
                let (reached, present) = offered.entry((u.holder(), kind)).or_default();
                if u.reachable && !u.possible {
                    reached.insert(&a.name);
                    there.insert(a.name.as_str());
                } else {
                    present.insert(&a.name);
                }
            }
        }
        let mut items: BTreeMap<(Step, Kind, &str, Option<&str>, String), Item> = BTreeMap::new();
        let (mut not_reached, mut unknown) = (0, Vec::new());
        for a in &cbom.assets {
            if a.kind != "algorithm" {
                continue;
            }
            let kind = Kind::of(a.primitive());
            let Some(kind) = kind.filter(|_| a.quantum_vulnerable()) else {
                let may_be = a.primitive() == "unknown" || kind.is_some() && !a.post_quantum();
                if may_be {
                    unknown.extend(a.uses.iter().filter(|u| u.reachable).map(|u| (a, u)));
                }
                continue;
            };
            for u in &a.uses {
                if !u.reachable {
                    not_reached += 1;
                    continue;
                }
                let of = u.holder();
                let none = Beside::default();
                let beside = offered.get(&(of, kind)).unwrap_or(&none);
                let package = of.map(|p| cbom.package(p));
                let (step, what, source) = match &package {
                    _ if u.hybrid.is_some() => hybrid(u, &beside.0),
                    None => own(kind, &beside.0),
                    Some(p) => dependency_step(kb, a, u, p, kind, beside),
                };
                let key = (step, kind, a.name.as_str(), of, what.clone());
                let item = items.entry(key).or_insert_with(|| Item {
                    step,
                    kind,
                    asset: a,
                    package: package
                        .as_ref()
                        .map(|p| format!("{} {}", p.name, p.version)),
                    through: package.and_then(|p| p.through),
                    uses: Vec::new(),
                    what,
                    source,
                });
                item.uses.push(u);
            }
        }
        let mut items: Vec<Item> = items.into_values().collect();
        items.sort_by(|a, b| {
            let by = |i: &Item<'_>| (i.kind, i.step, i.package.clone(), i.asset.name.clone());
            by(a).cmp(&by(b))
        });
        Migration {
            items,
            not_reached,
            unknown,
            there,
        }
    }

    /// What is said once: the items of one kind and step with the same to do in one package.
    fn entries(&self, kind: Kind, step: Step) -> BTreeMap<Entry<'_>, Vec<&Item<'a>>> {
        let mut by: BTreeMap<_, Vec<&Item>> = BTreeMap::new();
        for i in &self.items {
            if i.kind == kind && i.step == step {
                let of = (i.package.as_deref(), i.what.as_str(), i.source);
                by.entry(of).or_default().push(i);
            }
        }
        by
    }

    pub fn json(&self) -> Value {
        let item = |i: &Item| {
            json!({
                "step": i.step.id(),
                "kind": i.kind.id(),
                "algorithm": i.asset.name,
                "bom-ref": i.asset.reference,
                "package": i.package,
                "through": i.through,
                "what": i.what,
                "source": i.source,
                "uses": i.uses.iter().map(|u| json!({
                    "location": u.at.as_ref().map(location),
                    "use": u.does,
                    "possible": u.possible,
                })).collect::<Vec<_>>(),
            })
        };
        json!({
            "items": self.items.iter().map(item).collect::<Vec<_>>(),
            "not-reached": self.not_reached,
            "unknown": self.unknown.iter().map(|(a, u)| json!({
                "algorithm": a.name,
                "location": u.at.as_ref().map(location),
            })).collect::<Vec<_>>(),
            "post-quantum": self.there,
        })
    }

    pub fn markdown(&self) -> String {
        let mut out = String::new();
        let w = &mut out;
        writeln!(w, "# Migration to post-quantum cryptography\n").unwrap();
        if self.items.is_empty() {
            writeln!(
                w,
                "**The program reaches no public-key cryptography that a quantum computer \
                 breaks**, of what the CBOM names.\n"
            )
            .unwrap();
        } else {
            writeln!(w, "| to do | secrecy | signatures |").unwrap();
            writeln!(w, "|---|---|---|").unwrap();
            for (step, title, _) in STEPS {
                let (a, b) = (
                    self.entries(Kind::Secrecy, step).len(),
                    self.entries(Kind::Signature, step).len(),
                );
                if a + b > 0 {
                    writeln!(w, "| {title} | {a} | {b} |").unwrap();
                }
            }
            writeln!(
                w,
                "\nCounted are the entries below: one for each package and thing to do. What is \
                 encrypted, or agreed on, with an algorithm of the first column can be recorded \
                 today and read once there is a quantum computer; a signature has to hold on the \
                 day it is checked.\n"
            )
            .unwrap();
        }
        if !self.there.is_empty() {
            writeln!(
                w,
                "Post-quantum algorithms the program reaches: {}.\n",
                sentence(&self.there)
            )
            .unwrap();
        }
        for kind in [Kind::Secrecy, Kind::Signature] {
            if !self.items.iter().any(|i| i.kind == kind) {
                continue;
            }
            writeln!(w, "## {}\n", kind.title()).unwrap();
            for (step, title, why) in STEPS {
                self.section(w, kind, step, title, why);
            }
        }
        if !self.unknown.is_empty() {
            writeln!(w, "## Not known\n").unwrap();
            writeln!(
                w,
                "{} uses the program reaches are of an algorithm the CBOM does not name, or does \
                 not say this of. Each may be one more to migrate.\n",
                self.unknown.len()
            )
            .unwrap();
        }
        if self.not_reached > 0 {
            writeln!(
                w,
                "{} uses are in code the program does not reach, and are not listed.",
                self.not_reached
            )
            .unwrap();
        }
        out
    }

    fn section(&self, w: &mut String, kind: Kind, step: Step, title: &str, why: &str) {
        let by = self.entries(kind, step);
        if by.is_empty() {
            return;
        }
        writeln!(w, "### {title}\n\n{why}.\n").unwrap();
        for ((package, what, source), items) in by {
            let named: BTreeSet<&str> = items.iter().map(|i| i.asset.name.as_str()).collect();
            let place_of = match package {
                Some(p) => format!("**{p}**: {}", sentence(&named)),
                None => format!("**{}**", sentence(&named)),
            };
            writeln!(w, "- {place_of}. {what}.").unwrap();
            if let Some(t) = &items[0].through {
                writeln!(w, "  - in the build by `{t}`").unwrap();
            }
            let mut at: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
            for u in items.iter().flat_map(|i| &i.uses) {
                if let Some(a) = &u.at {
                    let does = at.entry(place(a)).or_default();
                    does.extend(u.does.as_deref());
                }
            }
            // (where it does something, before where it is only set up)
            let mut at: Vec<_> = at.into_iter().collect();
            at.sort_by_key(|(_, does)| does.is_empty());
            const SHOWN: usize = 5;
            let more = at.len().saturating_sub(SHOWN);
            let shown: Vec<String> = at
                .iter()
                .take(SHOWN)
                .map(|(p, does)| match does.is_empty() {
                    true => format!("`{}`", cell(p)),
                    false => format!("`{}` ({})", cell(p), sentence(does)),
                })
                .collect();
            if !shown.is_empty() {
                let more = match more {
                    0 => String::new(),
                    n => format!(" and {n} more"),
                };
                writeln!(w, "  - at {}{more}", shown.join(", ")).unwrap();
            }
            if let Some(s) = source {
                writeln!(w, "  - from {s}").unwrap();
            }
        }
        writeln!(w).unwrap();
    }
}

/// What there is to put in the place of an algorithm (NIST IR 8547, Tables 3 and 5).
fn instead(kind: Kind) -> &'static str {
    match kind {
        Kind::Secrecy => {
            "ML-KEM (FIPS 203) takes its place, alone or beside it in a hybrid such as X-Wing. \
             It is a KEM: one side sends a ciphertext, and keys and messages are larger"
        }
        Kind::Signature => {
            "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) takes its place; keys and signatures are \
             larger"
        }
    }
}

fn own<'a>(kind: Kind, beside: &BTreeSet<&str>) -> (Step, String, Option<&'a str>) {
    if beside.is_empty() {
        (Step::ChangeCode, instead(kind).to_string(), None)
    } else {
        let what = format!(
            "The program's own code reaches {} too, and the two are not seen to be combined: \
             where they are, this one is half of a hybrid and can stay",
            sentence(beside)
        );
        (Step::Look, what, None)
    }
}

/// A key exchange whose secret goes together with a post-quantum KEM's.
fn hybrid<'a>(u: &Use, beside: &BTreeSet<&str>) -> (Step, String, Option<&'a str>) {
    let kems = match beside.is_empty() {
        true => "a post-quantum KEM".to_string(),
        false => sentence(beside),
    };
    let (label, said) = u.hybrid.as_ref().expect("asked by the caller");
    if label == "yes" {
        let what = format!(
            "It is half of a hybrid and can stay: its secret is only used together with that of \
             {kems}"
        );
        return (Step::Nothing, what, None);
    }
    let also: Vec<&str> = said
        .iter()
        .filter_map(|d| d.strip_prefix("also: "))
        .map(|d| d.split(" line #").next().unwrap_or(d))
        .collect();
    let what = match also.first() {
        Some(a) => format!(
            "Its secret is used together with that of {kems}, and elsewhere too: {a}{}",
            match also.len() {
                1 => String::new(),
                n => format!(", and {} more", n - 1),
            }
        ),
        None => format!(
            "Its secret is used together with that of {kems}; not all of where it goes is known"
        ),
    };
    (Step::Look, what, None)
}

fn dependency_step<'a>(
    kb: &'a Kb,
    a: &Asset,
    u: &Use,
    package: &Package,
    kind: Kind,
    (reached, present): &Beside,
) -> (Step, String, Option<&'a str>) {
    let version = semver::Version::parse(&package.version).ok();
    let about =
        |o: &&OfferEntry| o.package == package.name && o.of.iter().any(|p| p == a.primitive());
    let offer = kb.offers.iter().find(about);
    if let Some(o) = offer {
        let source = Some(o.source.as_str());
        let read = version.as_ref().is_some_and(|v| o.versions.matches(v));
        if let Some(waits) = &o.waits {
            return (Step::Others, capital(waits), source);
        }
        let (Some(step), Some(since)) = (&o.step, &o.since) else {
            unreachable!("checked when the knowledge base is loaded");
        };
        // (a static that a function names is the use's symbol, and the function where it is)
        let apart = o.apart.as_ref().is_some_and(|apart| {
            let at = u.at.iter();
            let mut names = at.flat_map(|a| a.function.as_deref().into_iter().chain([&*a.symbol]));
            names.any(|n| apart.is_match(n))
        });
        let on = o.on.iter().any(|n| reached.contains(n.as_str())) && !apart;
        if !on {
            return match &version {
                Some(v) if v < since => (Step::Update, format!("From {since} on, {step}"), source),
                _ => (Step::Configure, capital(step), source),
            };
        }
        if let Some(done) = o.done.as_ref().filter(|_| read) {
            let (Some(feature), Some(enable)) = (&o.feature, &o.enable) else {
                return (Step::Nothing, capital(done), source);
            };
            return match &package.features {
                Some(f) if f.contains(feature) => (Step::Nothing, capital(done), source),
                Some(_) => (Step::Configure, capital(enable), source),
                None => {
                    let what = format!(
                        "The CBOM does not say whether its feature `{feature}` is on. If it is: \
                         {done}. If not: {enable}"
                    );
                    (Step::Look, what, source)
                }
            };
        }
    }
    let there = if reached.is_empty() { present } else { reached };
    if there.is_empty() {
        let what = "No post-quantum algorithm is in the package's code in this build, and the \
                    knowledge base has no entry for the package"
            .to_string();
        return (Step::Others, what, None);
    }
    let how = if reached.is_empty() {
        "has"
    } else {
        "also reaches"
    };
    let instead = match kind {
        Kind::Secrecy => "combined with this one or in its place",
        Kind::Signature => "beside this one or in its place",
    };
    let what = format!(
        "The package's code {how} {}, {instead} perhaps",
        sentence(there)
    );
    (Step::Look, what, offer.map(|o| o.source.as_str()))
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const X25519: &str = "quantum-vulnerable: elliptic-curve Diffie-Hellman";

    /// An algorithm of the CBOM, with its uses: (file, additional context, symbol).
    fn algorithm(name: &str, primitive: &str, level: Option<u8>, uses: &[[&str; 3]]) -> Value {
        let mut of = json!({ "primitive": primitive });
        let mut properties = vec![];
        if let Some(l) = level {
            of["nistQuantumSecurityLevel"] = l.into();
            let source = if l == 0 {
                X25519
            } else {
                "NIST IR 8547, Table 5"
            };
            properties.push(json!({ "name": "rcbom:quantum-level:source", "value": source }));
        }
        let at = |[file, context, symbol]: &[&str; 3]| json!({ "location": file, "line": 1, "symbol": symbol, "additionalContext": context });
        json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("crypto:algorithm:{name}"),
            "name": name,
            "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": of },
            "properties": properties,
            "evidence": { "occurrences": uses.iter().map(at).collect::<Vec<_>>() },
        })
    }

    fn package(name: &str, version: &str, features: Option<&str>) -> Value {
        let properties = features.map(|f| json!({ "name": "rcbom:features", "value": f }));
        json!({
            "type": "library",
            "name": name,
            "version": version,
            "properties": properties.into_iter().collect::<Vec<_>>(),
            "evidence": { "occurrences": [ {
                "location": "Cargo.lock",
                "additionalContext": format!("[manifest] {name}; reached via app -> {name}"),
            } ] },
        })
    }

    /// (step, package, what) of each entry.
    fn steps(components: Vec<Value>, dependencies: Value) -> Vec<(Step, Option<String>, String)> {
        let cbom = json!({
            "bomFormat": "CycloneDX",
            "components": components,
            "dependencies": dependencies,
        });
        let (cbom, kb) = (Cbom::read(&cbom).unwrap(), Kb::seed().unwrap());
        let of = Migration::of(&cbom, &kb);
        let all = of.items.iter();
        all.map(|i| (i.step, i.package.clone(), i.what.clone()))
            .collect()
    }

    fn rustls(version: &str, features: Option<&str>, ml_kem: bool, function: &str) -> Step {
        let file = format!("rustls-{version}/src/crypto/kx.rs");
        let context = format!("[reachable] in {function}; keyderive");
        let level = [[file.as_str(), context.as_str(), "x"]];
        let mut all = vec![
            package("rustls", version, features),
            algorithm("x25519", "key-agree", Some(0), &level),
        ];
        if ml_kem {
            all.push(algorithm("ML-KEM-768", "kem", Some(3), &level));
        }
        let steps = steps(all, json!([]));
        assert_eq!(steps.len(), 1, "{steps:?}");
        assert_eq!(steps[0].1.as_deref(), Some(&*format!("rustls {version}")));
        steps[0].0
    }

    /// The steps for an exchange of the program's own code, of which the CBOM says `said`, and
    /// for the making of its key.
    fn exchange(said: &str) -> Vec<(Step, String)> {
        let agree = format!("[reachable] in app::agree; use: keyderive{said}");
        let all = vec![
            algorithm(
                "x25519",
                "key-agree",
                Some(0),
                &[
                    ["src/main.rs", "[reachable] in app::key; use: keygen", "new"],
                    ["src/main.rs", &agree, "diffie_hellman"],
                ],
            ),
            algorithm(
                "ML-KEM-768",
                "kem",
                Some(3),
                &[[
                    "src/main.rs",
                    "[reachable] in app::agree; use: decapsulate",
                    "d",
                ]],
            ),
        ];
        let steps = steps(all, json!([]));
        steps.into_iter().map(|(s, _, what)| (s, what)).collect()
    }

    #[test]
    fn half_of_a_hybrid() {
        let mixed = "mixed: with ML-KEM-768, given to HKDF-SHA-256 at src/main.rs:9:4-9:8 as `new` line #00000000";
        // its key is half of the hybrid too
        let yes = exchange(&format!("; hybrid: yes; {mixed}"));
        assert!(yes.iter().all(|(s, _)| *s == Step::Nothing), "{yes:?}");
        assert!(yes[0].1.contains("half of a hybrid"), "{yes:?}");
        // used elsewhere too, or perhaps, it is for a person to look at, and so is its key
        let part = exchange(&format!(
            "; hybrid: in part; {mixed}; also: given to `std::fs::write` at src/main.rs:7:4-7:9 as `write` line #00000000"
        ));
        assert!(part.iter().all(|(s, _)| *s == Step::Look), "{part:?}");
        let said = |of: &[(Step, String)], what: &str| of.iter().any(|(_, w)| w.contains(what));
        assert!(
            said(&part, "elsewhere too: given to `std::fs::write` at"),
            "{part:?}"
        );
        assert!(!said(&part, "line #"), "{part:?}");
        let open = exchange(&format!(
            "; hybrid: undetermined; {mixed}; not followed: it is made a trait object"
        ));
        assert!(open.iter().all(|(s, _)| *s == Step::Look), "{open:?}");
        assert!(said(&open, "not all of where it goes is known"), "{open:?}");
        // a KEM beside it, of which nothing is said, is no hybrid
        let beside = exchange("");
        assert!(beside.iter().all(|(s, _)| *s == Step::Look), "{beside:?}");
        assert!(said(&beside, "not seen to be combined"), "{beside:?}");
    }

    #[test]
    fn rustls_by_version_provider_and_feature() {
        let (aws, ring) = (
            "rustls::crypto::aws_lc_rs::kx_group",
            "rustls::crypto::ring::kx::X25519",
        );
        let on = Some("aws_lc_rs,prefer-post-quantum,std");
        let off = Some("aws_lc_rs,std");
        assert_eq!(rustls("0.23.46", on, true, aws), Step::Nothing);
        assert_eq!(rustls("0.23.46", off, true, aws), Step::Configure);
        // the CBOM of an older build of the tool does not list the features
        assert_eq!(rustls("0.23.46", None, true, aws), Step::Look);
        // the provider of ring has no post-quantum group, even beside the one that has
        assert_eq!(rustls("0.23.46", on, true, ring), Step::Configure);
        assert_eq!(
            rustls("0.23.46", Some("ring"), false, ring),
            Step::Configure
        );
        assert_eq!(rustls("0.23.21", Some("ring"), false, ring), Step::Update);
        assert_eq!(
            rustls("0.21.12", Some(""), false, "rustls::kx"),
            Step::Update
        );
        // a version nobody read: that nothing is to be done is not said of it
        assert_ne!(rustls("0.24.0", on, true, aws), Step::Nothing);
    }

    #[test]
    fn own_code_alone_beside_and_in_a_hybrid() {
        let used = [["src/main.rs", "[reachable] in app::main; keyderive", "x"]];
        let classical = || algorithm("x25519", "key-agree", Some(0), &used);
        let only = |all, d| steps(all, d).iter().map(|s| s.0).collect::<Vec<_>>();
        assert_eq!(only(vec![classical()], json!([])), [Step::ChangeCode]);
        // a KEM in the same code may be the other half, or protect something else
        let kem = algorithm("ML-KEM-768", "kem", Some(3), &used);
        assert_eq!(
            only(vec![classical(), kem.clone()], json!([])),
            [Step::Look]
        );
        // a post-quantum signature says nothing of a key exchange
        let dsa = algorithm("ML-DSA-65", "signature", Some(3), &used);
        assert_eq!(only(vec![classical(), dsa], json!([])), [Step::ChangeCode]);
        // nor does a symmetric algorithm with a category
        let aes = algorithm("AES-256-GCM", "ae", Some(5), &used);
        assert_eq!(only(vec![classical(), aes], json!([])), [Step::ChangeCode]);
        // one that is not reached is not used
        let present = [["src/main.rs", "[present] in app::old; encapsulate", "x"]];
        let unused = algorithm("ML-KEM-768", "kem", Some(3), &present);
        assert_eq!(
            only(vec![classical(), unused], json!([])),
            [Step::ChangeCode]
        );
        // an algorithm made of a post-quantum one is not one to migrate
        let hybrid = algorithm("X-Wing", "kem", None, &used);
        let made_of = json!([{
            "ref": "crypto:algorithm:X-Wing",
            "dependsOn": ["crypto:algorithm:ML-KEM-768", "crypto:algorithm:x25519"],
        }]);
        assert_eq!(only(vec![hybrid, kem], made_of), []);
    }

    #[test]
    fn a_dependency_without_an_entry_and_uses_not_reached() {
        let at = "[reachable] in noise::dh; keyderive";
        let used = [["noise-rust-crypto-0.6.2/src/lib.rs", at, "x"]];
        let found = steps(
            vec![algorithm("x25519", "key-agree", Some(0), &used)],
            json!([]),
        );
        assert_eq!(found[0].0, Step::Others);
        // (by the path alone: the CBOM has no entry for the package)
        assert_eq!(found[0].1.as_deref(), Some("noise-rust-crypto 0.6.2"));
        let present = [["src/main.rs", "[present] in app::old; keyderive", "x"]];
        let cbom = json!({
            "bomFormat": "CycloneDX",
            "components": [algorithm("x25519", "key-agree", Some(0), &present)],
        });
        let (cbom, kb) = (Cbom::read(&cbom).unwrap(), Kb::seed().unwrap());
        let of = Migration::of(&cbom, &kb);
        assert!(of.items.is_empty());
        assert_eq!(of.not_reached, 1);
    }
}
