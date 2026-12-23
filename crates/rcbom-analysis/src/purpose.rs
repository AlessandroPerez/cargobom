//! Layer 3: is an operation there for security? An encryption, a signature or a key derivation
//! is, whatever is done with its result. A digest and a random number are by what is done with
//! theirs (`rcbom_facts::ResultOf`), each use of which is judged by the knowledge base's
//! `[[sink]]` entries, or, for a call into the crypto set, by the operation the CBOM cites there:
//! - one use for security is enough to say `security`;
//! - `non-security` is said only where every use is known and all are of a kind that asks
//!   nothing of the algorithm's strength;
//! - anything else is `undetermined`, with what leaves it open.
//!
//! What was hashed is looked at for one thing: a digest of what an operation keeps secret (what a
//! generator drew, a key derived, a text decrypted) is never `non-security`, as that of a
//! session's token is not, though it is only looked up. Of a secret that comes from elsewhere, a
//! password read from a file, nothing is known here.

use super::*;
use rcbom_facts::{CallId, ResultOf, UseKind};

/// Whether an operation is there for security.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Label {
    NonSecurity,
    Undetermined,
    Security,
}

impl Label {
    pub fn as_str(self) -> &'static str {
        match self {
            Label::NonSecurity => "non-security",
            Label::Undetermined => "undetermined",
            Label::Security => "security",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purpose {
    pub label: Label,
    /// The uses that say so, or that leave it open, each with where it is
    /// (`witness::span`, `witness::reads`).
    pub uses: Vec<String>,
    /// What says it, or leaves it open, beside a use.
    pub because: Vec<String>,
}

impl Purpose {
    fn new(label: Label, because: &str) -> Self {
        Purpose {
            label,
            uses: Vec::new(),
            because: vec![because.to_string()],
        }
    }

    /// As an occurrence's details give it: the label, the first uses, what else there is to
    /// say.
    pub(crate) fn details(&self) -> Vec<String> {
        const SHOWN: usize = 4;
        let mut out = vec![format!("purpose: {}", self.label.as_str())];
        out.extend(self.uses.iter().take(SHOWN).map(|u| format!("used: {u}")));
        if self.uses.len() > SHOWN {
            out.push(format!("used {} times more", self.uses.len() - SHOWN));
        }
        out.extend(self.because.iter().map(|b| format!("because {b}")));
        out
    }
}

type At = (String, usize, usize);

/// How a use names an operation whose algorithm is not known.
pub(super) const UNKNOWN: &str = "an unknown algorithm";

/// The operation the CBOM cites at a position.
struct Cited {
    primitive: String,
    family: String,
    name: String,
    component: bool,
    /// A key, a password: whatever is given to it is one.
    material: bool,
    /// It encrypts, signs or derives, by an algorithm that is not known.
    acts: bool,
}

/// Gives every occurrence of the assets its purpose.
pub(super) fn label(
    kb: &Kb,
    man: &Manifest,
    facts: &[CrateFacts],
    assets: &mut BTreeMap<String, Asset>,
) {
    let mut at: HashMap<At, Vec<Cited>> = HashMap::new();
    for a in assets.values() {
        for o in &a.occurrences {
            at.entry((o.location.clone(), o.line, o.offset))
                .or_default()
                .push(Cited {
                    primitive: a.algo.primitive.clone(),
                    family: a.algo.family.clone(),
                    name: match a.name.as_str() {
                        "unknown" => UNKNOWN.to_string(),
                        n => n.to_string(),
                    },
                    component: o.kind == Kind::Component,
                    material: a.algo.material.is_some(),
                    acts: a.algo.primitive == "unknown"
                        && o.function.as_deref().is_some_and(|f| kb.protects_by(f)),
                });
        }
    }
    // the results by call, each with the directory its positions are relative to
    let mut results: HashMap<&CallId, Vec<(&ResultOf, &Path)>> = HashMap::new();
    for f in facts {
        for r in f.reach.iter().flat_map(|r| &r.results) {
            results
                .entry(&r.call)
                .or_default()
                .push((r, Path::new(&f.krate.cwd)));
        }
    }
    let place = |cwd: &Path, l: &rcbom_facts::Loc| -> At {
        let p = PathBuf::from(&l.file);
        let p = if p.is_absolute() { p } else { cwd.join(p) };
        (man.location(&p), l.line, l.col.saturating_sub(1))
    };
    let of = |o: &Occurrence| {
        o.calls
            .iter()
            .chain(o.merged.iter().flat_map(|(_, _, c)| c))
            .filter_map(|c| results.get(c))
            .flatten()
            .collect::<Vec<_>>()
    };
    // where what an operation keeps secret is given to another
    let mut secret: BTreeMap<At, &str> = BTreeMap::new();
    for o in assets.values().flat_map(|a| &a.occurrences) {
        let (is, may) = match o.function.as_deref() {
            Some("generate") => ("was drawn at random", "may have been drawn at random"),
            Some("keyderive") => ("is a key derived", "may be a key derived"),
            Some("decapsulate") => ("is a secret agreed on", "may be a secret agreed on"),
            Some("decrypt" | "encrypt or decrypt") => ("was decrypted", "may have been decrypted"),
            _ => continue,
        };
        for (r, cwd) in of(o) {
            for u in &r.uses {
                if matches!(u.kind, UseKind::Call { crypto: true, .. }) {
                    // (what is certain is said first)
                    let what = if u.sure { is } else { may };
                    let known = secret.entry(place(cwd, &u.at)).or_insert(what);
                    let order = |w: &str| (w.starts_with("may "), w.to_string());
                    if order(what) < order(known) {
                        *known = what;
                    }
                }
            }
        }
    }
    let protects = |c: &&Cited| !c.component && (c.material || c.acts || kb.protects(&c.primitive));
    // where a key derivation is that makes what an operation protects with: HKDF may also make a
    // label that all may read, and what is given to it is then not there for security. (What is
    // derived may be derived from again.)
    let derivations: Vec<(At, Vec<_>)> = assets
        .values()
        .filter(|a| kb.derives(&a.algo.primitive, &a.algo.family))
        .flat_map(|a| &a.occurrences)
        .map(|o| ((o.location.clone(), o.line, o.offset), of(o)))
        .collect();
    let mut keys: HashSet<At> = HashSet::new();
    loop {
        let before = keys.len();
        for (here, found) in &derivations {
            let makes_a_key = found.iter().any(|(r, cwd)| {
                r.uses.iter().filter(|u| u.sure).any(|u| {
                    let UseKind::Call {
                        callee,
                        crypto,
                        arg,
                    } = &u.kind
                    else {
                        return false;
                    };
                    if !crypto {
                        let callee = crate::matcher::strip_generics(callee);
                        return kb.sink(&callee, *arg, "kdf").is_some_and(|s| s.security);
                    }
                    let role = kb.role(&crate::matcher::strip_generics(callee), *arg);
                    let p = place(cwd, &u.at);
                    at.get(&p).into_iter().flatten().filter(protects).any(|c| {
                        if kb.derives(&c.primitive, &c.family) {
                            keys.contains(&p) && p != *here
                        } else if role == Some(crate::provenance::LENGTH) {
                            false
                        } else {
                            role.is_some() || *arg == 0 || !kb.is_content("kdf", &c.primitive)
                        }
                    })
                })
            });
            if makes_a_key {
                keys.insert(here.clone());
            }
        }
        if keys.len() == before {
            break;
        }
    }
    let judge = |primitive: &str, o: &Occurrence| -> Purpose {
        let here = (o.location.clone(), o.line, o.offset);
        if o.kind == Kind::Component {
            return match at[&here]
                .iter()
                .find(|c| !c.component && kb.protects(&c.primitive))
            {
                Some(c) => Purpose::new(Label::Security, &format!("it is part of {}", c.name)),
                None => Purpose::new(Label::Undetermined, "it is part of an operation left open"),
            };
        }
        if o.tier != Tier::Reachable {
            return Purpose::new(
                Label::Undetermined,
                "it is not reached from the entry points",
            );
        }
        let found = of(o);
        if found.is_empty() {
            return Purpose::new(
                Label::Undetermined,
                if o.function.as_deref() == Some("unknown") {
                    "what the operation does is not known"
                } else if o.generic_body {
                    "it is in generic code of the library's, which its users complete"
                } else {
                    "its result is not followed from here"
                },
            );
        }
        // (each use with where it is: first those that are certain, then those an operation of the
        // CBOM's makes, and in the order of the source)
        type Uses = BTreeSet<((bool, bool, At), String)>;
        let (mut security, mut plain, mut open) = (Uses::new(), Uses::new(), Uses::new());
        let mut because = BTreeSet::new();
        // (the secret may be given to the hasher this one makes, or updates)
        let mut digests = secret.get(&here);
        for (r, cwd) in found {
            because.extend(r.open.iter().cloned());
            for u in &r.uses {
                let p = place(cwd, &u.at);
                let there = at.get(&p).into_iter().flatten();
                let at_operation = there.clone().any(|c| c.acts || protects(&c));
                let named = |f: &str| {
                    let f = PathBuf::from(f);
                    man.location(&if f.is_absolute() { f } else { cwd.join(f) })
                };
                let say = |what: &str| {
                    let at = crate::witness::span(&u.at, &named);
                    let reads = crate::witness::reads(u.text.as_ref(), u.mark.as_ref());
                    let may = if u.sure { "" } else { "may be " };
                    let order = (!u.sure, !at_operation, p.clone());
                    (order, format!("{may}{what} at {at}{reads}"))
                };
                match &u.kind {
                    UseKind::Key { .. } => {
                        plain.insert(say("what a container finds an element by"));
                    }
                    UseKind::Compared => {
                        open.insert(say("compared"));
                    }
                    UseKind::Branched => {
                        open.insert(say("branched on"));
                    }
                    UseKind::Returned => {
                        open.insert(say("returned to the library's users"));
                    }
                    UseKind::Call {
                        callee,
                        crypto,
                        arg,
                    } => {
                        let to = format!("given to `{callee}`");
                        let plainly = crate::matcher::strip_generics(callee);
                        if let Some(s) = kb.sink(&plainly, *arg, primitive) {
                            let uses = match (s.security, u.sure) {
                                (true, true) => &mut security,
                                (true, false) => &mut open,
                                (false, _) => &mut plain,
                            };
                            uses.insert(say(&format!("{}, {to}", s.because)));
                            continue;
                        }
                        if !crypto {
                            open.insert(say(&to));
                            continue;
                        }
                        // the boundary check cites every call into the crypto set, or excuses
                        // it as no operation: hashed again or converted, it is followed on
                        let cited = at.get(&p).map_or(&[][..], Vec::as_slice);
                        // (the hasher itself, that the secret is given to there)
                        if *arg == 0 && cited.iter().any(|c| c.primitive == primitive) {
                            digests = digests.or(secret.get(&p));
                        }
                        let role = kb.role(&plainly, *arg);
                        if role == Some(crate::provenance::LENGTH) {
                            continue;
                        }
                        if let Some(c) = cited.iter().find(&protects) {
                            // (what only may be given to it may as well not be)
                            let security = if u.sure { &mut security } else { &mut open };
                            // (the receiver, the first argument of all, is the key's or the
                            // operation's own state)
                            if kb.derives(&c.primitive, &c.family) && !keys.contains(&p) {
                                open.insert(say(&format!(
                                    "given to {} as what it derives from",
                                    c.name
                                )));
                            } else if let Some(r) = role {
                                security.insert(say(&format!("given to {} as its {r}", c.name)));
                            } else if *arg > 0 && (c.acts || kb.is_content(primitive, &c.primitive))
                            {
                                open.insert(say(&format!("given to {} as data", c.name)));
                            } else {
                                security.insert(say(&format!("given to {}", c.name)));
                            }
                        } else if cited.iter().any(|c| c.primitive == "unknown") {
                            open.insert(say(&format!("{to}, of unknown algorithm,")));
                        }
                    }
                }
            }
        }
        let (label, uses) = if !security.is_empty() {
            because.clear();
            (Label::Security, security)
        } else if let Some(what) = digests.filter(|_| primitive != "drbg") {
            because = BTreeSet::from([format!("what it digests {what}")]);
            (Label::Undetermined, open)
        } else if !open.is_empty() || !because.is_empty() {
            (Label::Undetermined, open)
        } else if plain.is_empty() {
            because.insert("nothing is done with its content".to_string());
            (Label::Undetermined, plain)
        } else {
            (Label::NonSecurity, plain)
        };
        Purpose {
            label,
            uses: uses.into_iter().map(|(_, u)| u).collect(),
            because: because.into_iter().collect(),
        }
    };
    let mut said: HashMap<(String, usize), Purpose> = HashMap::new();
    for (key, a) in assets.iter() {
        for (i, o) in a.occurrences.iter().enumerate() {
            let by_function = |o: &Occurrence| {
                o.kind != Kind::Component
                    && o.function.as_deref().is_some_and(|f| kb.protects_by(f))
            };
            let p = if a.algo.material.is_some() || kb.protects(&a.algo.primitive) || by_function(o)
            {
                Purpose {
                    label: Label::Security,
                    uses: Vec::new(),
                    because: Vec::new(),
                }
            } else {
                judge(&a.algo.primitive, o)
            };
            said.insert((key.clone(), i), p);
        }
    }
    for (key, a) in assets.iter_mut() {
        for (i, o) in a.occurrences.iter_mut().enumerate() {
            o.purpose = said.remove(&(key.clone(), i));
        }
    }
}

impl Asset {
    /// The purpose of the asset: `security` where one of its occurrences is there for it,
    /// `non-security` where all are not.
    pub fn purpose(&self) -> Option<Label> {
        self.occurrences
            .iter()
            .filter_map(|o| o.purpose.as_ref())
            .map(|p| p.label)
            .max()
    }
}
