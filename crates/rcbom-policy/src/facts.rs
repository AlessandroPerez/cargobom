//! What a CBOM says of each use of an asset, as a rule's conditions ask for it. A CBOM leaves
//! things open, and a condition on one of them neither holds nor fails: it may hold.

use crate::policy::{Any, Number, Rule, plain};
use rcbom_analysis::parts;
use rcbom_kb::registry;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const ALGORITHM: &str = "the algorithm";
/// What an algorithm that is known would say.
pub const OF_THE_ALGORITHM: &[&str] = &[
    "the kind of algorithm",
    "the mode",
    "the padding",
    "the parameter set or key size",
    "the curve",
    "the classical security level",
    "the NIST quantum security level",
    "the object identifier",
    "whether a quantum computer breaks it",
];

/// Does a condition hold?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holds {
    Yes,
    No,
    /// What it asks for is not known.
    Maybe,
}

/// The values the CBOM gives for one thing.
#[derive(Clone, Debug, Default)]
pub struct Fact {
    values: BTreeSet<String>,
    /// All of them apply (a protocol's versions), and not one of them (where a key comes from).
    all: bool,
    /// It may also be something else, or nothing is known.
    open: bool,
}

impl Fact {
    fn known<S: Into<String>>(values: impl IntoIterator<Item = S>) -> Fact {
        Fact {
            values: values.into_iter().map(Into::into).collect(),
            ..Fact::default()
        }
    }

    fn all<S: Into<String>>(values: impl IntoIterator<Item = S>) -> Fact {
        Fact {
            all: true,
            ..Fact::known(values)
        }
    }

    /// There is no such thing here: a digest's curve.
    fn none() -> Fact {
        Fact::default()
    }

    fn unknown() -> Fact {
        Fact {
            open: true,
            ..Fact::default()
        }
    }

    /// The value where there is one; `otherwise` where the CBOM has none.
    fn of(v: &Value, otherwise: Fact) -> Fact {
        match v {
            Value::String(s) if plain(s) != "unknown" => Fact::known([s.clone()]),
            Value::Number(n) => Fact::known([n.to_string()]),
            Value::String(_) => Fact::unknown(),
            _ => otherwise,
        }
    }

    fn holds(&self, one: impl Fn(&str) -> Option<bool>) -> Holds {
        let each: Vec<Option<bool>> = self.values.iter().map(|v| one(v)).collect();
        let yes = each.contains(&Some(true));
        let certain = if self.all {
            yes
        } else {
            !self.open && !each.is_empty() && each.iter().all(|h| *h == Some(true))
        };
        if certain {
            Holds::Yes
        } else if !self.open && !yes && !each.contains(&None) {
            Holds::No
        } else {
            Holds::Maybe
        }
    }

    fn is(&self, asked: &Any) -> Holds {
        self.holds(|v| Some(asked.values().iter().any(|a| plain(a) == plain(v))))
    }

    /// Does it come from there? What a caller gives (`parameter`) may come from anywhere.
    fn comes_from(&self, asked: &Any) -> Holds {
        self.holds(|v| {
            let there = asked.values().iter().any(|a| plain(a) == plain(v));
            (there || v != "parameter").then_some(there)
        })
    }

    fn is_named(&self, asked: &Any) -> Holds {
        self.holds(|v| Some(asked.values().iter().any(|a| named(a, v))))
    }

    fn measures(&self, asked: &Number) -> Holds {
        self.holds(|v| asked.holds(v))
    }
}

/// Is it the name asked for? Hyphens and spaces are nothing (`AES128`), but in a pattern, where
/// `*-SHA-2` would else be in `PBKDF2-SHA-256`.
fn named(asked: &str, name: &str) -> bool {
    let (asked_low, name_low) = (asked.to_lowercase(), name.to_lowercase());
    let mut parts = asked_low.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(last) = parts.next_back() else {
        return plain(asked) == plain(name);
    };
    let rest = name_low.strip_prefix(first);
    let Some(mut rest) = rest.and_then(|r| r.strip_suffix(last)) else {
        return false;
    };
    parts.all(|p| match rest.find(p) {
        Some(i) => {
            rest = &rest[i + p.len()..];
            true
        }
        None => false,
    })
}

/// Where a use is.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct At {
    pub file: String,
    pub line: u64,
    /// From 0.
    pub column: u64,
    pub symbol: String,
    /// The function it is in.
    pub function: Option<String>,
}

/// One use of an asset, or the asset itself where the CBOM has no occurrence of it.
#[derive(Clone, Debug)]
pub struct Use {
    pub at: Option<At>,
    /// What it does there (`encrypt`), where that is known.
    pub does: Option<String>,
    /// One of the algorithms that may reach the call, by a way that may not be taken.
    pub possible: bool,
    pub reachable: bool,
    /// Is the secret of a key exchange only used together with that of a post-quantum KEM
    /// (`yes`, `in part`, `undetermined`), and where: none where the CBOM says nothing of it.
    pub hybrid: Option<(String, Vec<String>)>,
    functions: Fact,
    purpose: Fact,
    reachability: Fact,
    /// The arguments by role, or None where the CBOM does not say them by use.
    details: Vec<String>,
}

/// A cryptographic asset of a CBOM.
pub struct Asset {
    pub name: String,
    pub reference: String,
    pub kind: String,
    pub uses: Vec<Use>,
    /// The occurrences where it is a part of another algorithm (the hash of an HMAC): the
    /// algorithm it is a part of is what a policy judges there.
    pub parts: usize,
    names: Fact,
    primitive: Fact,
    mode: Fact,
    padding: Fact,
    parameter_set: Fact,
    curve: Fact,
    environment: Fact,
    platform: Fact,
    certification: Fact,
    classical_level: Fact,
    quantum_level: Fact,
    oid: Fact,
    size: Fact,
    material: Fact,
    versions: Fact,
    subject: Fact,
    issuer: Fact,
    quantum: Fact,
    advisory: Fact,
    /// Where its arguments come from, over all of its uses.
    provenance: Vec<(String, Fact)>,
    /// Is one of the algorithms it is made of post-quantum (X-Wing, of ML-KEM and X25519)?
    hybrid: bool,
}

/// A package of the build.
#[derive(Clone, Debug, Default)]
pub struct Package {
    pub name: String,
    pub version: String,
    /// The packages it came into the build by, from the program's: `xh -> reqwest -> rustls`.
    pub through: Option<String>,
    /// The features it is built with, where the CBOM says.
    pub features: Option<BTreeSet<String>>,
}

/// What a CBOM says of its assets as a whole.
pub struct Cbom {
    pub assets: Vec<Asset>,
    /// Has it been compared with the known advisories?
    pub advisories: bool,
    /// The packages, as the paths of their files begin: `rustls-0.23.46`.
    packages: BTreeMap<String, Package>,
}

fn property<'a>(c: &'a Value, name: &str) -> Option<&'a str> {
    let all = c["properties"].as_array().into_iter().flatten();
    let mut found = all.filter(|p| p["name"] == name);
    found.next()?["value"].as_str()
}

/// The ways a value may have come about, `parameter (..) or hard-coded (..)`, by their kind.
fn origins(text: &str) -> Fact {
    let (mut kinds, mut depth, mut kind) = (Vec::new(), 0i32, String::new());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if depth == 0 && rest.starts_with(" or ") {
            kinds.push(std::mem::take(&mut kind));
            rest = &rest[4..];
            continue;
        }
        match c {
            '(' | '<' | '[' => depth += 1,
            ')' | '>' | ']' => depth -= 1,
            c if depth == 0 => kind.push(c),
            _ => {}
        }
        rest = &rest[c.len_utf8()..];
    }
    kinds.push(kind);
    let kinds: Vec<String> = kinds.iter().map(|k| k.trim().to_string()).collect();
    Fact {
        open: kinds.iter().any(|k| k == "unknown"),
        ..Fact::known(
            kinds
                .into_iter()
                .filter(|k| k != "unknown" && !k.is_empty()),
        )
    }
}

/// How a package came into the build, as Layer 1 says it of the lock file's entry.
fn way_in(c: &Value) -> Option<String> {
    let all = c["evidence"]["occurrences"]
        .as_array()
        .into_iter()
        .flatten();
    let mut all = all.filter_map(|o| o["additionalContext"].as_str());
    all.find_map(|x| {
        Some(
            x.split_once("reached via ")?
                .1
                .split(';')
                .next()?
                .to_string(),
        )
    })
}

impl Cbom {
    pub fn read(cbom: &Value) -> anyhow::Result<Cbom> {
        if cbom["bomFormat"] != "CycloneDX" {
            anyhow::bail!("not a CycloneDX document");
        }
        let entries = |v: &Value| v.as_array().cloned().unwrap_or_default();
        let advisories = !cbom["vulnerabilities"].is_null()
            || property(&cbom["metadata"], "rcbom:run:advisories").is_some();
        let mut assets = Vec::new();
        let mut packages = BTreeMap::new();
        // (components may be nested)
        let mut work = entries(&cbom["components"]);
        work.reverse();
        while let Some(c) = work.pop() {
            work.extend(entries(&c["components"]).into_iter().rev());
            if c["type"] == "cryptographic-asset" {
                assets.push(Asset::read(&c, cbom, advisories));
            } else if let (Some(name), Some(version)) = (c["name"].as_str(), c["version"].as_str())
            {
                let package = Package {
                    name: name.to_string(),
                    version: version.to_string(),
                    through: way_in(&c),
                    features: property(&c, "rcbom:features").map(|f| {
                        let all = f.split(',').filter(|f| !f.is_empty());
                        all.map(str::to_string).collect()
                    }),
                };
                packages.insert(format!("{name}-{version}"), package);
            }
        }
        let resists: BTreeSet<String> = assets
            .iter()
            .filter(|a| a.post_quantum())
            .map(|a| a.reference.clone())
            .collect();
        for d in cbom["dependencies"].as_array().into_iter().flatten() {
            let made_of = d["dependsOn"].as_array().into_iter().flatten();
            let mut made_of = made_of.filter_map(Value::as_str);
            if made_of.any(|r| resists.contains(r)) {
                let mut all = assets.iter_mut();
                if let Some(a) = all.find(|a| d["ref"] == *a.reference) {
                    a.hybrid = true;
                }
            }
        }
        Ok(Cbom {
            assets,
            advisories,
            packages,
        })
    }

    /// The package whose files are under `path`: by its name and version alone, where the CBOM
    /// has no entry for it.
    pub fn package(&self, path: &str) -> Package {
        if let Some(p) = self.packages.get(path) {
            return p.clone();
        }
        let at = crate::report::version_at(path).unwrap_or(path.len());
        Package {
            name: path[..at].trim_end_matches('-').to_string(),
            version: path[at..].to_string(),
            ..Package::default()
        }
    }
}

impl Use {
    /// The directory of the dependency whose code it is in, `rustls-0.23.46`; None for the
    /// program's own.
    pub fn holder(&self) -> Option<&str> {
        let file = &self.at.as_ref()?.file;
        crate::report::dependency(file)
            .then(|| file.split_once('/').map(|(p, _)| p))
            .flatten()
    }

    /// Does it agree on a key (or may: what it does is not known), where the program gets?
    fn exchanges(&self) -> bool {
        let does = |f: &String| f == "keyderive";
        self.reachable && (self.functions.values.iter().any(does) || self.functions.open)
    }

    /// What the CBOM says of it beside where it is.
    pub fn said(&self) -> String {
        let text = |f: &Fact| {
            let values: Vec<&str> = f.values.iter().map(String::as_str).collect();
            match (values.is_empty(), f.open) {
                (true, true) => "undetermined".to_string(),
                (_, true) => format!("{} or other", values.join(" or ")),
                _ => values.join(" or "),
            }
        };
        let mut out = text(&self.reachability);
        if self.possible {
            out.push_str(", only possible");
        }
        out.push_str(&format!(", purpose {}", text(&self.purpose)));
        for role in ["key", "nonce", "iv", "salt", "password"] {
            let given = format!("{role}: ");
            if let Some(d) = self.details.iter().find_map(|d| d.strip_prefix(&given)) {
                out.push_str(&format!(", {role} {}", text(&origins(d))));
            }
        }
        out
    }
}

impl Asset {
    /// The kind of algorithm, `unknown` where the CBOM does not say one.
    pub fn primitive(&self) -> &str {
        self.primitive
            .values
            .first()
            .map_or("unknown", String::as_str)
    }

    /// Does a quantum computer break it, by what the CBOM says?
    pub fn quantum_vulnerable(&self) -> bool {
        !self.hybrid && self.quantum.is(&Any::One("vulnerable".into())) == Holds::Yes
    }

    /// Is it one of NIST's security categories, or a hybrid with one that is?
    pub fn post_quantum(&self) -> bool {
        let category = |v: &String| v.parse::<u8>().is_ok_and(|l| l > 0);
        let symmetric = [
            "hash",
            "xof",
            "drbg",
            "mac",
            "kdf",
            "ae",
            "block-cipher",
            "stream-cipher",
        ];
        self.hybrid
            || !symmetric.contains(&self.primitive())
                && self.quantum_level.values.iter().any(category)
    }

    fn read(c: &Value, cbom: &Value, advisories: bool) -> Asset {
        let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let properties = &c["cryptoProperties"];
        let a = &properties["algorithmProperties"];
        let name = text(&c["name"]);
        let reference = text(&c["bom-ref"]);
        let family = a["algorithmFamily"]
            .as_str()
            .or_else(|| property(c, "rcbom:algorithm-family"));
        let set = a["parameterSetIdentifier"].as_str();
        let mut names = vec![name.clone()];
        if let Some(f) = family {
            names.push(f.to_string());
            names.extend(set.map(|s| format!("{f}{s}")));
            // (the registry has a family for each of RSA's schemes)
            if f.starts_with("RSA") {
                names.push("RSA".into());
            }
        }
        let names = Fact {
            open: plain(&name) == "unknown",
            ..Fact::all(names.into_iter().filter(|n| plain(n) != "unknown"))
        };
        // what the algorithm has none of is not unknown
        let primitive = a["primitive"].as_str().unwrap_or("unknown");
        let bare = ["hash", "xof", "drbg", "mac", "kdf"].contains(&primitive);
        let has = |what: &[&str]| match family.and_then(|f| registry::says(f, what)) {
            Some(false) => Fact::none(),
            None if bare => Fact::none(),
            _ => Fact::unknown(),
        };
        let symmetric = bare || ["ae", "block-cipher", "stream-cipher"].contains(&primitive);
        let level = &a["nistQuantumSecurityLevel"];
        let broken = property(c, "rcbom:quantum-level:source")
            .is_some_and(|s| s.starts_with("quantum-vulnerable"));
        let functions: Vec<String> = a["cryptoFunctions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f.as_str().map(str::to_string))
            .collect();
        let certificate = &properties["certificateProperties"];
        let material = &properties["relatedCryptoMaterialProperties"];
        let protocol = &properties["protocolProperties"];
        let mut states = BTreeSet::new();
        for v in cbom["vulnerabilities"].as_array().into_iter().flatten() {
            let about = v["properties"].as_array().into_iter().flatten();
            let mut about =
                about.filter(|p| p["name"] == "rcbom:advisory:asset" && p["value"] == *reference);
            let mut affects = v["affects"].as_array().into_iter().flatten();
            if about.next().is_some() || affects.any(|a| a["ref"] == *reference) {
                states.extend(v["analysis"]["state"].as_str().map(str::to_string));
            }
        }
        let advisory = Fact {
            // (one in triage may be exploitable, and one not looked for may be there)
            open: !advisories || states.contains("in_triage"),
            ..Fact::all(states)
        };
        let mut asset = Asset {
            kind: text(&properties["assetType"]),
            names,
            primitive: Fact::of(&a["primitive"], Fact::unknown()),
            mode: Fact::of(&a["mode"], has(&["{mode}", "CBC", "GCM", "CTR"])),
            padding: Fact::of(&a["padding"], has(&["{padding}", "PKCS", "OAEP"])),
            parameter_set: Fact::of(
                &a["parameterSetIdentifier"],
                if ["SHA-1", "MD5"].contains(&family.unwrap_or_default()) {
                    Fact::none()
                } else {
                    Fact::unknown()
                },
            ),
            curve: Fact::of(
                if a["ellipticCurve"].is_null() {
                    &a["curve"]
                } else {
                    &a["ellipticCurve"]
                },
                has(&["{ellipticCurve}"]),
            ),
            environment: Fact::of(&a["executionEnvironment"], Fact::unknown()),
            platform: Fact::of(&a["implementationPlatform"], Fact::unknown()),
            certification: match a["certificationLevel"].as_array() {
                Some(l) => Fact::all(l.iter().filter_map(Value::as_str)),
                None => Fact::unknown(),
            },
            classical_level: Fact::of(&a["classicalSecurityLevel"], Fact::unknown()),
            quantum_level: Fact::of(level, Fact::unknown()),
            oid: Fact::of(&properties["oid"], Fact::unknown()),
            size: Fact::of(&material["size"], Fact::unknown()),
            material: Fact::of(&material["type"], Fact::unknown()),
            versions: match property(c, "rcbom:protocol:versions") {
                Some(v) => Fact::all(v.split(',')),
                None => Fact::of(&protocol["version"], Fact::unknown()),
            },
            subject: Fact::of(&certificate["subjectName"], Fact::unknown()),
            issuer: Fact::of(&certificate["issuerName"], Fact::unknown()),
            // (a level of 0 is no more than "below the first": of a hash, that it is weak)
            quantum: if broken || !symmetric && level.as_u64() == Some(0) {
                Fact::known(["vulnerable"])
            } else if symmetric || level.as_u64().is_some() {
                Fact::none()
            } else {
                Fact::unknown()
            },
            advisory,
            provenance: Vec::new(),
            hybrid: false,
            uses: Vec::new(),
            parts: 0,
            name,
            reference,
        };
        for p in c["properties"].as_array().into_iter().flatten() {
            if let Some(role) = p["name"]
                .as_str()
                .and_then(|n| n.strip_prefix("rcbom:provenance:"))
            {
                let all = p["value"].as_str().unwrap_or_default();
                let all = origins(&all.replace(',', " or "));
                asset.provenance.push((role.to_string(), all));
            }
        }
        // (what is not said of one use is said of the asset)
        let purpose = match property(c, "rcbom:purpose") {
            Some(p @ ("security" | "non-security")) => Fact::known([p]),
            _ => Fact::unknown(),
        };
        let reachability = match property(c, "rcbom:reachability") {
            Some(r) => Fact::known([r]),
            None => Fact::unknown(),
        };
        let whole = Use {
            at: None,
            does: None,
            possible: false,
            reachable: property(c, "rcbom:reachability") != Some("present"),
            functions: Fact {
                open: functions.iter().any(|f| f == "unknown") || functions.is_empty(),
                ..Fact::all(functions.iter().filter(|f| *f != "unknown").cloned())
            },
            hybrid: None,
            purpose,
            reachability,
            details: Vec::new(),
        };
        let occurrences = c["evidence"]["occurrences"].as_array();
        for o in occurrences.into_iter().flatten() {
            let context = o["additionalContext"].as_str().unwrap_or_default();
            let (tags, rest) = context.split_at(context.find(" in ").unwrap_or(0));
            if tags.contains("[component]") {
                asset.parts += 1;
                continue;
            }
            let details: Vec<String> = parts(rest).into_iter().map(str::to_string).collect();
            let detail = |k: &str| details.iter().find_map(|d| d.strip_prefix(k));
            let mut one = Use {
                at: Some(At {
                    file: text(&o["location"]),
                    line: o["line"].as_u64().unwrap_or(0),
                    column: o["offset"].as_u64().unwrap_or(0),
                    symbol: text(&o["symbol"]),
                    function: detail(" in ").map(str::to_string),
                }),
                possible: detail("member: ").is_some_and(|m| m.contains(", possible")),
                ..whole.clone()
            };
            for tier in ["reachable", "present"] {
                if tags.contains(&format!("[{tier}]")) {
                    one.reachable = tier == "reachable";
                    one.reachability = Fact::known([tier]);
                }
            }
            if let Some(f) = detail("use: ") {
                one.does = (f != "unknown").then(|| f.to_string());
                one.functions = Fact {
                    open: f == "unknown",
                    ..Fact::known(f.split(" or ").filter(|f| *f != "unknown"))
                };
            }
            match detail("purpose: ") {
                Some("undetermined") => one.purpose = Fact::unknown(),
                Some(p) => one.purpose = Fact::known([p]),
                None => {}
            }
            if let Some(h) = detail("hybrid: ") {
                let said = details.iter().filter(|d| {
                    let says = ["mixed: ", "also: ", "not followed: "];
                    says.iter().any(|s| d.starts_with(s))
                });
                one.hybrid = Some((h.to_string(), said.cloned().collect()));
            }
            one.details = details;
            asset.uses.push(one);
        }
        if asset.uses.is_empty() && asset.parts == 0 {
            asset.uses.push(whole);
        }
        asset.set_up_hybrids();
        asset
    }

    /// The keys of an exchange are half of a hybrid with it: where each exchange in the code of
    /// one package is, what else is done there with the algorithm is too.
    fn set_up_hybrids(&mut self) {
        let mut by: BTreeMap<Option<String>, bool> = BTreeMap::new();
        for u in self.uses.iter().filter(|u| u.exchanges()) {
            let yes = u.hybrid.as_ref().is_some_and(|(h, _)| h == "yes");
            *by.entry(u.holder().map(str::to_string)).or_insert(true) &= yes;
        }
        for u in self.uses.iter_mut().filter(|u| u.hybrid.is_none()) {
            if by.get(&u.holder().map(str::to_string)) == Some(&true) && !u.exchanges() {
                u.hybrid = Some(("yes".to_string(), Vec::new()));
            }
        }
    }

    /// Whether a rule is about a use of the asset, and what is not known where it may be.
    pub fn matches(&self, u: &Use, rule: &Rule) -> (Holds, Vec<String>) {
        if plain(&rule.asset_type) != plain(&self.kind) {
            return (Holds::No, Vec::new());
        }
        let mut open = Vec::new();
        let mut no = false;
        let mut ask = |holds: Option<Holds>, what: &str| match holds {
            Some(Holds::No) => no = true,
            Some(Holds::Maybe) => open.push(what.to_string()),
            _ => {}
        };
        let is = |f: &Fact, asked: &Option<Any>| asked.as_ref().map(|a| f.is(a));
        let measures = |f: &Fact, asked: &Option<Number>| asked.as_ref().map(|a| f.measures(a));
        let equal =
            |f: &Fact, asked: &Option<String>| asked.as_ref().map(|a| f.is(&Any::One(a.clone())));
        let name = rule.name.as_ref();
        ask(name.map(|n| self.names.is_named(n)), ALGORITHM);
        ask(
            is(&self.primitive, &rule.primitive),
            "the kind of algorithm",
        );
        ask(is(&self.mode, &rule.mode), "the mode");
        ask(is(&self.padding, &rule.padding), "the padding");
        let set = measures(&self.parameter_set, &rule.parameter_set_identifier);
        ask(set, "the parameter set or key size");
        ask(is(&self.curve, &rule.curve), "the curve");
        let environment = is(&self.environment, &rule.execution_environment);
        ask(environment, "the execution environment");
        let platform = is(&self.platform, &rule.implementation_platform);
        ask(platform, "the platform");
        let certification = is(&self.certification, &rule.certification_level);
        ask(certification, "the certification");
        ask(
            is(&u.functions, &rule.crypto_functions),
            "what the call does",
        );
        let classical = measures(&self.classical_level, &rule.classical_security_level);
        ask(classical, "the classical security level");
        let level = measures(&self.quantum_level, &rule.nist_quantum_security_level);
        ask(level, "the NIST quantum security level");
        ask(equal(&self.oid, &rule.oid), "the object identifier");
        ask(measures(&self.size, &rule.size), "the size");
        ask(is(&self.material, &rule.kind), "the kind of material");
        ask(is(&self.versions, &rule.version), "the version");
        ask(equal(&self.subject, &rule.subject_name), "the subject");
        ask(equal(&self.issuer, &rule.issuer_name), "the issuer");
        let quantum = is(&self.quantum, &rule.quantum);
        ask(quantum, "whether a quantum computer breaks it");
        let purpose = is(&u.purpose, &rule.purpose);
        ask(purpose, "whether it is there for security");
        let reachability = is(&u.reachability, &rule.reachability);
        ask(reachability, "whether the program reaches it");
        let hybrid = match &u.hybrid {
            Some((h, _)) if h != "undetermined" => Fact::known([h.as_str()]),
            Some(_) => Fact::unknown(),
            None => Fact::none(),
        };
        let hybrid = is(&hybrid, &rule.hybrid);
        ask(
            hybrid,
            "whether it is only used together with a post-quantum KEM",
        );
        let advisory = is(&self.advisory, &rule.advisory);
        ask(advisory, "whether a known vulnerability is reached");
        for (role, asked) in &rule.provenance {
            let found = if u.at.is_some() && !u.details.is_empty() {
                let given = format!("{role}: ");
                let given = u.details.iter().find_map(|d| d.strip_prefix(&given));
                given.map_or_else(Fact::none, origins)
            } else {
                let of = self.provenance.iter().find(|(r, _)| r == role);
                of.map_or_else(Fact::unknown, |(_, f)| f.clone())
            };
            ask(
                Some(found.comes_from(asked)),
                &format!("where the {role} comes from"),
            );
        }
        match (no, open.is_empty()) {
            (true, _) => (Holds::No, Vec::new()),
            (_, true) => (Holds::Yes, open),
            _ => (Holds::Maybe, open),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_or_a_pattern_of_names() {
        assert!(named("AES128", "aes-128") && !named("SHA-1", "HMAC-SHA-1"));
        for name in ["HMAC-SHA-1", "hkdf-sha-1"] {
            assert!(named("*-SHA-1", name), "{name}");
        }
        assert!(named("*-SHA-1-*", "PBKDF2-SHA-1-1000"));
        assert!(!named("*-SHA-1-*", "HMAC-SHA-1") && !named("*-SHA-1", "SHA-1"));
        assert!(!named("*-SHA-2*", "PBKDF2-SHA-512") && named("*-SHA-2*", "PBKDF2-SHA-256"));
        assert!(named("RSA*MGF1*", "RSA-OAEP-SHA-256-MGF1-SHA-1") && named("*", "x"));
        assert!(!named("a*a", "a") && !named("a*b*c", "ac"));
    }

    #[test]
    fn origins_by_kind() {
        let f = origins("computed (a::<u8 or u16>::b) or hard-coded (literal at line 3)");
        assert_eq!(
            f.values.iter().map(String::as_str).collect::<Vec<_>>(),
            ["computed", "hard-coded"]
        );
        let asked = |s: &str| f.is(&Any::One(s.into()));
        assert_eq!(asked("hard-coded"), Holds::Maybe);
        assert_eq!(asked("file"), Holds::No);
        let given = |s: &str| origins("parameter (`key` of f)").comes_from(&Any::One(s.into()));
        assert_eq!(given("hard-coded"), Holds::Maybe);
        assert_eq!(given("parameter"), Holds::Yes);
        assert!(origins("unknown").open);
    }
}
