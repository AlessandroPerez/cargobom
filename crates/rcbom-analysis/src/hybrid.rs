//! Is a key exchange that a quantum computer breaks half of a hybrid? It is where its secret is
//! only used together with that of a post-quantum KEM (`rcbom_facts::Mixed`): where all it goes
//! to is a hash, a MAC or a key derivation of the CBOM's that takes the KEM's too. The KEM is
//! post-quantum where the knowledge base says so of every algorithm its call may be of.
//!
//! - `yes`: all is known of where the secret goes, and it is there (`if at all`, where it is not
//!   certain that it comes to any use: what is derived of it may not have it);
//! - `in part`: it is, and certainly somewhere else too;
//! - `undetermined`: it is, and may be somewhere else. Where a hash took the secret and no KEM's
//!   was found with it, no more is said: the search for a KEM's finds what is certain, and may
//!   miss one.
//!
//! That the secret is compared, or branched on, is no other use: that it is not zero is asked of
//! it. Nothing is said of an exchange beside a KEM whose secrets are not found to come together.

use super::*;
use rcbom_facts::{CallId, ResultOf, ResultUse, UseKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Only {
    Yes,
    Undetermined,
    InPart,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hybrid {
    only: Only,
    /// Where the two come together, and what else the secret is given to.
    mixed: BTreeSet<String>,
    also: BTreeSet<String>,
    because: BTreeSet<String>,
}

impl Hybrid {
    pub(crate) fn details(&self) -> Vec<String> {
        const SHOWN: usize = 4;
        let label = match self.only {
            Only::Yes => "yes",
            Only::Undetermined => "undetermined",
            Only::InPart => "in part",
        };
        let mut out = vec![format!("hybrid: {label}")];
        for (what, all) in [("mixed", &self.mixed), ("also", &self.also)] {
            // (what is certain first: it is what the label rests on)
            let mut all: Vec<&String> = all.iter().collect();
            all.sort_by_key(|u| u.starts_with("may be "));
            out.extend(all.iter().take(SHOWN).map(|u| format!("{what}: {u}")));
            if all.len() > SHOWN {
                out.push(format!("{what} {} times more", all.len() - SHOWN));
            }
        }
        out.extend(self.because.iter().map(|b| format!("not followed: {b}")));
        out
    }
}

/// A position in the source (location, line, 0-based column).
type At = (String, usize, usize);

/// An operation of the CBOM's, as the calls it stands for name it.
struct Operation {
    name: String,
    primitive: String,
    /// It is a KEM that a quantum computer does not break.
    resists: bool,
}

/// Says of each key exchange whether it is half of a hybrid.
pub(super) fn label(
    kb: &Kb,
    man: &Manifest,
    facts: &[CrateFacts],
    checked: &[Checked],
    assets: &mut BTreeMap<String, Asset>,
) {
    let mut results: HashMap<&CallId, Vec<(&ResultOf, &Path)>> = HashMap::new();
    for f in facts {
        let all = f.reach.iter().flat_map(|r| &r.results);
        for r in all {
            results
                .entry(&r.call)
                .or_default()
                .push((r, Path::new(&f.krate.cwd)));
        }
    }
    results.retain(|_, all| all.iter().any(|(r, _)| r.mixed.is_some()));
    if results.is_empty() {
        return;
    }
    let mut operations: HashMap<CallId, Vec<Operation>> = HashMap::new();
    for a in assets.values() {
        let category = kb.quantum_category(&a.algo.family, &a.name);
        for o in a.occurrences.iter().filter(|o| o.kind != Kind::Component) {
            for c in &o.calls {
                operations.entry(c.clone()).or_default().push(Operation {
                    name: a.name.clone(),
                    primitive: a.algo.primitive.clone(),
                    resists: a.algo.primitive == "kem" && category.is_some_and(|q| q.category > 0),
                });
            }
        }
    }
    // what the CBOM has at a position, by name: one call may be of any of several algorithms
    let mut cited: HashMap<At, BTreeSet<&str>> = HashMap::new();
    for a in assets.values() {
        let name = match a.name.as_str() {
            "unknown" => purpose::UNKNOWN,
            n => n,
        };
        for o in a.occurrences.iter().filter(|o| o.kind != Kind::Component) {
            let merged = o.merged.iter().map(|(line, offset, _)| (*line, *offset));
            for (line, offset) in merged.chain([(o.line, o.offset)]) {
                let at = (o.location.clone(), line, offset);
                cited.entry(at).or_default().insert(name);
            }
        }
    }
    // and where every call into a crypto package is one that does nothing with a secret
    let mut idle: HashMap<At, bool> = HashMap::new();
    for c in checked {
        let at = (c.location.clone(), c.line, c.offset);
        *idle.entry(at).or_insert(true) &= kb.idle(&c.verdict);
    }
    let judge = |found: &[(&ResultOf, &Path)]| -> Hybrid {
        let (mut mixed, mut also, mut because) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let mut perhaps = BTreeSet::new();
        let mut certainly = false;
        for (r, cwd) in found {
            let named = |f: &str| {
                let f = PathBuf::from(f);
                man.location(&if f.is_absolute() { f } else { cwd.join(f) })
            };
            let say = |what: &str, u: &ResultUse| {
                let at = crate::witness::span(&u.at, &named);
                let reads = crate::witness::reads(u.text.as_ref(), u.mark.as_ref());
                let may = if u.sure { "" } else { "may be " };
                format!("{may}{what} at {at}{reads}")
            };
            let given = |u: &ResultUse| match &u.kind {
                UseKind::Call { callee, .. } => format!("given to `{callee}`"),
                UseKind::Returned => "returned to the library's users".to_string(),
                UseKind::Key { .. } => "what a container finds an element by".to_string(),
                UseKind::Compared => "compared".to_string(),
                UseKind::Branched => "branched on".to_string(),
            };
            // (the same call in another instance of its function, or in another binary)
            let Some(m) = &r.mixed else {
                because.insert("in other code its secret is used without a KEM's".to_string());
                continue;
            };
            because.extend(m.open.iter().cloned());
            // (a cipher is made by `new` as a hash is, and mixes nothing)
            let mixes = |c: &CallId| {
                let of = operations.get(c);
                of.is_none_or(|all| all.iter().any(|o| kb.mixes(&o.primitive)))
            };
            let unseen = m.unseen.iter().any(mixes);
            for at in &m.at {
                let here = operations.get(&at.call).map_or(&[][..], Vec::as_slice);
                let by = here.iter().find(|o| kb.mixes(&o.primitive));
                let resists = |calls: &&Vec<CallId>| {
                    calls.iter().all(|c| {
                        let of = operations.get(c).map_or(&[][..], Vec::as_slice);
                        !of.is_empty() && of.iter().all(|o| o.resists)
                    })
                };
                let with = at.with.iter().find(resists);
                if let (Some(by), Some(with)) = (by, with) {
                    let kems: BTreeSet<&str> = with
                        .iter()
                        .flat_map(|c| &operations[c])
                        .map(|o| o.name.as_str())
                        .collect();
                    let kems = Vec::from_iter(kems).join(" or ");
                    let what = format!("with {kems}, given to {}", by.name);
                    if at.given.sure {
                        mixed.insert(say(&what, &at.given));
                    } else {
                        let sure = ResultUse {
                            sure: true,
                            ..at.given.clone()
                        };
                        perhaps.insert(say(&format!("if at all, {what}"), &sure));
                    }
                } else {
                    let may = ResultUse {
                        sure: false,
                        ..at.given.clone()
                    };
                    also.insert(say(&given(&at.given), &may));
                }
            }
            for u in &m.uses {
                let what = match &u.kind {
                    UseKind::Compared | UseKind::Branched => continue,
                    UseKind::Call {
                        callee,
                        crypto,
                        arg,
                    } => {
                        let plainly = crate::matcher::strip_generics(callee);
                        // (whether it is zero, in constant time)
                        if kb
                            .sink(&plainly, *arg, "key-agree")
                            .is_some_and(|s| s.because.starts_with("compared"))
                        {
                            continue;
                        }
                        let at = (named(&u.at.file), u.at.line, u.at.col.saturating_sub(1));
                        match cited.get(&at) {
                            Some(all) if *crypto => {
                                let all: Vec<&str> = all.iter().copied().collect();
                                format!("given to {}", all.join(" or "))
                            }
                            // (what converts it, or asks of it, is no operation: that the
                            // boundary check has it as one, and as no other, is asked for)
                            None if *crypto && idle.get(&at) == Some(&true) => continue,
                            _ => given(u),
                        }
                    }
                    _ => given(u),
                };
                let u = ResultUse {
                    sure: u.sure && !unseen,
                    ..u.clone()
                };
                certainly |= u.sure;
                also.insert(say(&what, &u));
            }
        }
        // (what is certain is said once)
        let sure = also.clone();
        also.retain(|u| u.strip_prefix("may be ").is_none_or(|u| !sure.contains(u)));
        let only = if certainly {
            Only::InPart
        } else if also.is_empty() && because.is_empty() {
            Only::Yes
        } else {
            Only::Undetermined
        };
        if only == Only::Yes && mixed.is_empty() {
            mixed = perhaps;
        }
        Hybrid {
            only,
            mixed,
            also,
            because,
        }
    };
    let mut said: HashMap<(String, usize), Hybrid> = HashMap::new();
    for (key, a) in assets.iter() {
        for (i, o) in a.occurrences.iter().enumerate() {
            let found: Vec<_> = o
                .calls
                .iter()
                .filter_map(|c| results.get(c))
                .flatten()
                .copied()
                .collect();
            if a.algo.primitive != "key-agree" || o.kind == Kind::Component || found.is_empty() {
                continue;
            }
            let h = judge(&found);
            if !h.mixed.is_empty() {
                said.insert((key.clone(), i), h);
            }
        }
    }
    for (key, a) in assets.iter_mut() {
        for (i, o) in a.occurrences.iter_mut().enumerate() {
            o.hybrid = said.remove(&(key.clone(), i));
        }
    }
}
