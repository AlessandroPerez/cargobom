//! Layer 4: the security advisories of the RustSec database that match a package of the build,
//! each with a VEX verdict from the walk of Layer 2: does the artifact's code reach what the
//! advisory names?
//!
//! The database is read from a directory (`cargo audit` keeps one, or a clone of
//! `rustsec/advisory-db`); nothing is fetched. An advisory is matched against the packages of
//! `Cargo.lock` that come from crates.io, and its verdict is one of CycloneDX's:
//! - `exploitable`: a function it names is reached, with the calls that lead there;
//! - `not_affected`: the package is only in the lock file, no crate of it is in an artifact, or
//!   none of the code named (of the package, where the advisory names none) is reached; or the
//!   advisory is for another platform;
//! - `in_triage`: anything the walk does not decide, with the reason: the advisory names no
//!   function and the package's code is reached, a name the version built does not have, a way to
//!   the function that is not followed, native code, code that runs when the program is built.
//!
//! Where an advisory names no function and the knowledge base says which are at fault
//! (`[[advisory]]`), those are asked.
//!
//! `not_affected` is the verdict that must not be wrong, and is given only where every artifact's
//! walk says so.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use platforms::Platform;
use rcbom_analysis::{Advisories, Analysis};
use rcbom_facts::{CrateFacts, Found};
use rcbom_kb::{AdvisoryEntry, Kb};
use rcbom_manifest::{Manifest, Pkg, Scope};
use rustsec::advisory::Informational;
use rustsec::{Advisory, Lockfile, Version};
use serde_json::{Value, json};

/// An advisory database as read from a directory.
pub struct Db {
    advisories: Vec<Advisory>,
    /// What it is: the commit of its repository, where it is one, and how many advisories.
    pub revision: String,
    /// The files that are no advisory this version reads, as `package/file`.
    pub unread: Vec<String>,
}

impl Db {
    pub fn open(dir: &Path) -> Result<Db> {
        let crates = dir.join("crates");
        let mut files = Vec::new();
        for package in std::fs::read_dir(&crates).with_context(|| {
            format!(
                "{} is no RustSec advisory database (a clone of \
                 https://github.com/rustsec/advisory-db)",
                dir.display()
            )
        })? {
            let package = package?;
            if package.file_type()?.is_dir() {
                for f in std::fs::read_dir(package.path())? {
                    let f = f?.path();
                    if f.extension().is_some_and(|e| e == "md") {
                        files.push(f);
                    }
                }
            }
        }
        files.sort();
        // (one advisory in a format this version does not know is not the others')
        let (mut advisories, mut unread) = (Vec::new(), Vec::new());
        for f in &files {
            match Advisory::load_file(f) {
                Ok(a) => advisories.push(a),
                Err(_) => unread.push(f.strip_prefix(&crates).unwrap_or(f).display().to_string()),
            }
        }
        if advisories.is_empty() {
            bail!("{} holds no advisory", crates.display());
        }
        let revision = format!(
            "RustSec advisory-db {}, {} advisories",
            commit(dir).unwrap_or_else(|| "(no commit)".into()),
            advisories.len()
        );
        Ok(Db {
            advisories,
            revision,
            unread,
        })
    }

    /// The advisories that match a package of the lock file, those of packages in the build
    /// first asked of the walk (`Matched::questions`).
    pub fn matched<'a>(
        &'a self,
        kb: &'a Kb,
        man: &'a Manifest,
        target: &str,
    ) -> Result<Matched<'a>> {
        let mut by_package: BTreeMap<&str, Vec<&Advisory>> = BTreeMap::new();
        for a in &self.advisories {
            let m = &a.metadata;
            if m.withdrawn.is_none() && m.source.as_ref().is_none_or(|s| s.is_default_registry()) {
                by_package.entry(m.package.as_str()).or_default().push(a);
            }
        }
        let path = man.workspace_root.join("Cargo.lock");
        let lock = Lockfile::load(&path).with_context(|| format!("reading {}", path.display()))?;
        let mut out = Matched {
            db: self,
            entries: Vec::new(),
            informational: Vec::new(),
            elsewhere: BTreeSet::new(),
            platform: Platform::find(target),
        };
        for p in &lock.packages {
            let Some(of) = by_package.get(p.name.as_str()) else {
                continue;
            };
            let of: Vec<&Advisory> = of
                .iter()
                .copied()
                .filter(|a| a.versions.is_vulnerable(&p.version))
                .collect();
            let version = p.version.to_string();
            let from_crates_io = |id: &str| id.starts_with(CRATES_IO);
            match &p.source {
                Some(s) if s.is_default_registry() => {}
                // (a fork, a vendored copy: another code under the name and the version)
                _ => {
                    if !of.is_empty() {
                        out.elsewhere.insert(format!("{} {version}", p.name));
                    }
                    continue;
                }
            }
            let built = man.packages.iter().find(|b| {
                b.name == p.name.as_str() && b.version == p.version && from_crates_io(&b.id.repr)
            });
            for a in of {
                match (&a.metadata.informational, built) {
                    // about the package, not about code of it
                    (Some(Informational::Unmaintained | Informational::Notice), Some(b)) => {
                        out.informational.push((a, b));
                    }
                    (Some(Informational::Unmaintained | Informational::Notice), None) => {}
                    _ => {
                        let mut functions = functions(a, &p.version);
                        let stated = kb
                            .advisory(a.id().as_str(), &p.version)
                            .filter(|_| functions.is_empty());
                        if let Some(s) = stated {
                            functions.clone_from(&s.functions);
                        }
                        out.entries.push(Entry {
                            advisory: a,
                            name: p.name.as_str().to_string(),
                            version: p.version.clone(),
                            built,
                            functions,
                            stated,
                        });
                    }
                }
            }
        }
        out.entries.sort_by(|a, b| {
            (a.advisory.id().as_str(), &a.name, &a.version).cmp(&(
                b.advisory.id().as_str(),
                &b.name,
                &b.version,
            ))
        });
        Ok(out)
    }
}

/// How cargo writes the identity of a package of crates.io.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index#";

/// The commit a directory is a checkout of, with its date: of the directory's own repository,
/// not of one it is somewhere inside.
fn commit(dir: &Path) -> Option<String> {
    dir.join(".git").exists().then_some(())?;
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["log", "-1", "--format=%H of %cs"])
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    Some(String::from_utf8(out.stdout).ok()?.trim().to_string()).filter(|s| !s.is_empty())
}

/// The functions an advisory names for a version of its package.
fn functions(a: &Advisory, version: &Version) -> Vec<String> {
    a.affected
        .iter()
        .flat_map(|f| &f.functions)
        .filter(|(_, reqs)| reqs.is_empty() || reqs.iter().any(|r| r.matches(version)))
        .map(|(path, _)| path.to_string())
        .collect()
}

/// An advisory against one version of a package of the lock file.
struct Entry<'a> {
    advisory: &'a Advisory,
    name: String,
    version: Version,
    /// The package in the build, if it is.
    built: Option<&'a Pkg>,
    functions: Vec<String>,
    /// Where the functions are the knowledge base's.
    stated: Option<&'a AdvisoryEntry>,
}

pub struct Matched<'a> {
    db: &'a Db,
    entries: Vec<Entry<'a>>,
    /// The advisories that state something of a package and name no fault of its code:
    /// unmaintained, a notice.
    informational: Vec<(&'a Advisory, &'a Pkg)>,
    /// The packages an advisory's name and version fit that do not come from crates.io.
    elsewhere: BTreeSet<String>,
    /// The platform built for, where it is one RustSec knows.
    platform: Option<&'static Platform>,
}

/// What the walks of all artifacts say of one question, from the least to the most.
#[derive(Clone, Debug, Default)]
struct Answer {
    /// The artifacts whose code reaches it, and the calls that lead there in the first.
    reached: Vec<String>,
    chain: Option<rcbom_analysis::Chain>,
    /// Why it is open, by artifact.
    open: BTreeMap<String, Vec<String>>,
    unresolved: Vec<String>,
    /// The build has not compiled it (`AdvisoryEntry::optional`).
    not_compiled: Vec<String>,
    not_reached: Vec<String>,
    not_linked: Vec<String>,
}

impl Answer {
    fn said(&self, version: &Version) -> String {
        if !self.reached.is_empty() {
            return format!("reached in {}", self.reached.join(", "));
        }
        if let Some((why, artifacts)) = self.open.first_key_value() {
            return format!("not decided in {}: {why}", artifacts.join(", "));
        }
        if !self.unresolved.is_empty() {
            return format!("no such item in version {version}");
        }
        if !self.not_reached.is_empty() {
            return "not reached".into();
        }
        if !self.not_compiled.is_empty() {
            return "not compiled in this build".into();
        }
        "not in any artifact".into()
    }

    /// No artifact reaches it, whatever is linked: nothing is left open.
    fn excluded(&self) -> bool {
        self.reached.is_empty() && self.open.is_empty() && self.unresolved.is_empty()
    }
}

/// A verdict, in CycloneDX's words.
struct Verdict {
    state: &'static str,
    justification: Option<&'static str>,
    detail: String,
}

impl Verdict {
    fn not_affected(justification: &'static str, detail: String) -> Verdict {
        Verdict {
            state: "not_affected",
            justification: Some(justification),
            detail,
        }
    }

    fn triage(detail: impl Into<String>) -> Verdict {
        Verdict {
            state: "in_triage",
            justification: None,
            detail: detail.into(),
        }
    }
}

impl Matched<'_> {
    /// What the walks are asked (`rcbom_facts::ADVISORIES_ENV`): of each package with an
    /// advisory, whether any of its code is reached, and each function named.
    pub fn questions(&self) -> String {
        let mut lines = BTreeSet::new();
        for e in &self.entries {
            if let Some(b) = e.built
                && let Some(lib) = &b.lib_name
            {
                let dir = b.manifest_dir.display();
                for path in std::iter::once("").chain(e.functions.iter().map(String::as_str)) {
                    lines.insert(format!("{lib}\t{dir}\t{path}"));
                }
            }
        }
        lines.into_iter().collect::<Vec<_>>().join("\n")
    }

    fn answer(
        &self,
        man: &Manifest,
        facts: &[CrateFacts],
        an: &Analysis,
        dir: &str,
        path: &str,
        optional: bool,
    ) -> Answer {
        let mut out = Answer::default();
        for (f, r) in facts.iter().filter_map(|f| Some((f, f.reach.as_ref()?))) {
            let artifact = r.artifact.clone();
            let found = r
                .advisories
                .iter()
                .find(|a| a.dir == dir && a.path == path)
                .map(|a| &a.found);
            match found {
                Some(Found::NotLinked) => out.not_linked.push(artifact),
                Some(Found::NotReached { statics }) => match self.run_for(man, dir, statics) {
                    None => out.not_reached.push(artifact),
                    Some(by) => out
                        .open
                        .entry(format!(
                            "the compiler may run it for a static of {by}, whose value is in the \
                             artifact"
                        ))
                        .or_default()
                        .push(artifact),
                },
                Some(Found::Unresolved) if optional => out.not_compiled.push(artifact),
                Some(Found::Unresolved) => out.unresolved.push(artifact),
                Some(Found::Open(why)) => {
                    out.open.entry(why.clone()).or_default().push(artifact);
                }
                Some(Found::Reached { name, chain, .. }) => {
                    if out.chain.is_none() {
                        out.chain = Some(rcbom_analysis::chain(man, f, an, name, chain));
                    }
                    out.reached.push(artifact);
                }
                None => out
                    .open
                    .entry("the walk was not asked".into())
                    .or_default()
                    .push(artifact),
            }
        }
        for v in [
            &mut out.reached,
            &mut out.unresolved,
            &mut out.not_compiled,
            &mut out.not_reached,
            &mut out.not_linked,
        ]
        .into_iter()
        .chain(out.open.values_mut())
        {
            v.sort();
            v.dedup();
        }
        out
    }

    /// The first of the crates, by their root files, that is the package in `dir` or depends on
    /// it: its statics may be made with the package's functions.
    fn run_for(&self, man: &Manifest, dir: &str, statics: &[String]) -> Option<String> {
        let of = man
            .packages
            .iter()
            .find(|p| p.manifest_dir.display().to_string() == dir)?;
        statics.iter().find_map(|root| {
            let p = man.owner_of(Path::new(root))?;
            let mut seen = BTreeSet::new();
            let mut stack = vec![&p.id];
            while let Some(id) = stack.pop() {
                if *id == of.id {
                    return Some(p.name.clone());
                }
                if seen.insert(id)
                    && let Some(d) = man.by_id(id)
                {
                    stack.extend(&d.runtime_deps);
                }
            }
            None
        })
    }

    /// Is the advisory only for processors or systems the build is not for?
    fn other_platform(&self, a: &Advisory) -> Option<String> {
        let (of, here) = (a.affected.as_ref()?, self.platform?);
        let (arch, os) = (here.target_arch.as_str(), here.target_os.as_str());
        if !of.arch.is_empty() && !of.arch.iter().any(|x| x == arch) {
            return Some(format!("only on {}; built for {arch}", of.arch.join(", ")));
        }
        if !of.os.is_empty() && !of.os.iter().any(|x| x == os) {
            return Some(format!("only on {}; built for {os}", of.os.join(", ")));
        }
        None
    }

    fn verdict(&self, e: &Entry, walked: bool, whole: &Answer, named: &[Answer]) -> Verdict {
        let Some(b) = e.built else {
            return Verdict::not_affected(
                "code_not_present",
                "in Cargo.lock only: no package of this build depends on it".into(),
            );
        };
        if let Some(why) = self.other_platform(e.advisory) {
            return Verdict::not_affected("requires_environment", why);
        }
        let reached: Vec<&str> = e
            .functions
            .iter()
            .zip(named)
            .filter(|(_, a)| !a.reached.is_empty())
            .map(|(f, _)| f.as_str())
            .collect();
        let nightly = e.stated.and_then(|s| s.nightly.as_ref());
        if !reached.is_empty() && nightly.is_some_and(|n| rcbom_kb::covers(n, &e.version)) {
            return Verdict::triage(format!(
                "version {} compiles {} with a nightly compiler only, as the analysis's is: the \
                 program's code reaches it here, and does not have it when a stable compiler \
                 builds it",
                e.version,
                list(&reached)
            ));
        }
        if !reached.is_empty() {
            return Verdict {
                state: "exploitable",
                justification: None,
                detail: format!("the program's code reaches {}", list(&reached)),
            };
        }
        if b.scope == Scope::Build {
            return Verdict::triage(
                "only build scripts and procedural macros use the package: it runs when the \
                 program is built, which is not analysed, and what it makes may be in the program",
            );
        }
        if !walked {
            return Verdict::triage("the program's code was not analysed");
        }
        if !e.functions.is_empty() && named.iter().all(Answer::excluded) {
            return if named.iter().all(|a| a.not_reached.is_empty()) {
                let compiled = named.iter().all(|a| a.not_compiled.is_empty());
                Verdict::not_affected(
                    "code_not_present",
                    if compiled {
                        "no code of the package is in an artifact".into()
                    } else {
                        let of: Vec<&str> = e.functions.iter().map(String::as_str).collect();
                        format!("the build does not compile {}", list(&of))
                    },
                )
            } else {
                Verdict::not_affected(
                    "code_not_reachable",
                    format!(
                        "the program's code does not reach {}",
                        list(&e.functions.iter().map(String::as_str).collect::<Vec<_>>())
                    ),
                )
            };
        }
        if whole.excluded() {
            // (what the walk sees is Rust: a library in another language may be called by any
            // package that declares its functions)
            if let Some(l) = &b.links {
                return Verdict::triage(format!(
                    "the package brings native code (`{l}`), which is not analysed"
                ));
            }
            return if whole.not_reached.is_empty() {
                Verdict::not_affected(
                    "code_not_present",
                    "no code of the package is in an artifact".into(),
                )
            } else {
                Verdict::not_affected(
                    "code_not_reachable",
                    "the program's code does not reach any of the package's".into(),
                )
            };
        }
        let open: Vec<String> = e
            .functions
            .iter()
            .zip(named)
            .filter(|(_, a)| !a.excluded())
            .map(|(f, a)| format!("{f}: {}", a.said(&e.version)))
            .collect();
        if !open.is_empty() {
            return Verdict::triage(open.join("; "));
        }
        Verdict::triage(format!(
            "the advisory names no function; the package's code: {}",
            whole.said(&e.version)
        ))
    }

    /// The verdicts, as the CBOM has them (`rcbom_analysis::to_cyclonedx`).
    pub fn verdicts(&self, man: &Manifest, facts: &[CrateFacts], an: &Analysis) -> Advisories {
        let mut out = Advisories::default();
        let walked = facts.iter().any(|f| f.reach.is_some());
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for e in &self.entries {
            let (whole, named) = match e.built {
                Some(b) if b.lib_name.is_some() => {
                    let dir = b.manifest_dir.display().to_string();
                    let optional = e.stated.is_some_and(|s| s.optional);
                    let ask = |path: &str, optional: bool| {
                        self.answer(man, facts, an, &dir, path, optional)
                    };
                    let named = e.functions.iter().map(|f| ask(f, optional)).collect();
                    (ask("", false), named)
                }
                _ => (
                    Answer::default(),
                    vec![Answer::default(); e.functions.len()],
                ),
            };
            let v = self.verdict(e, walked, &whole, &named);
            *counts.entry(v.state).or_default() += 1;
            out.entries
                .push(self.entry(e, &v, walked, &whole, &named, an));
            match e.built {
                Some(b) => {
                    out.packages.entry(b.id.clone()).or_default();
                }
                None => out.not_built.push((e.name.clone(), e.version.to_string())),
            }
        }
        out.not_built.sort();
        out.not_built.dedup();
        for (a, b) in &self.informational {
            let kind = a
                .metadata
                .informational
                .as_ref()
                .map_or("notice", |i| i.as_str());
            out.packages
                .entry(b.id.clone())
                .or_default()
                .push((format!("rcbom:advisory:{kind}"), a.id().to_string()));
        }
        out.run
            .push(("rcbom:run:advisories".into(), self.db.revision.clone()));
        let of = |s: &str| counts.get(s).copied().unwrap_or(0);
        out.summary = format!(
            "{} advisories match: {} reached, {} not decided, {} not affecting the build",
            self.entries.len(),
            of("exploitable"),
            of("in_triage"),
            of("not_affected"),
        );
        if !self.elsewhere.is_empty() {
            out.notes.push(format!(
                "advisories exist for {}, by name and version, but the package here does not \
                 come from crates.io: not matched",
                self.elsewhere
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.db.unread.is_empty() {
            out.notes.push(format!(
                "{} files of the advisory database could not be read as advisories: {}",
                self.db.unread.len(),
                self.db.unread.join(", ")
            ));
        }
        out
    }

    fn entry(
        &self,
        e: &Entry,
        v: &Verdict,
        walked: bool,
        whole: &Answer,
        named: &[Answer],
        an: &Analysis,
    ) -> Value {
        let a = e.advisory;
        let m = &a.metadata;
        let id = a.id().as_str();
        let package = format!("pkg:cargo/{}@{}", e.name, e.version);
        let mut props = Vec::new();
        let mut prop = |n: &str, v: String| {
            props.push(json!({ "name": format!("rcbom:advisory:{n}"), "value": v }))
        };
        if let Some(i) = &m.informational {
            prop("kind", i.as_str().to_string());
        }
        for c in &m.categories {
            prop("category", c.to_string());
        }
        // (the calls that lead to each function reached; to the package's code where none is
        // named)
        let mut at = BTreeSet::new();
        if walked && e.built.is_some() {
            for (f, a) in e.functions.iter().zip(named) {
                prop("function", format!("{f}: {}", a.said(&e.version)));
            }
            if let Some(s) = e.stated {
                prop(
                    "functions-from",
                    format!(
                        "the knowledge base, the advisory naming none: {}",
                        s.because
                    ),
                );
            }
            prop("package-code", whole.said(&e.version));
            let of = if e.functions.is_empty() {
                std::slice::from_ref(whole)
            } else {
                named
            };
            let chains = of.iter().filter_map(|a| a.chain.as_ref());
            // (two paths of one function: `aes_gcm::AesGcm::decrypt`, `aes_gcm::Aead::decrypt`)
            let mut said = BTreeSet::new();
            for c in chains {
                if !c.text.is_empty() && said.insert(&c.text) {
                    prop("reached-by", c.text.clone());
                }
                at.extend(c.at.iter().cloned());
            }
        }
        for r in rcbom_analysis::assets_of(an, (&e.name, &e.version.to_string()), &at) {
            prop("asset", r);
        }

        let mut out = json!({
            "bom-ref": format!("advisory:{id}:{}@{}", e.name, e.version),
            "id": id,
            "source": {
                "name": "RustSec",
                "url": format!("https://rustsec.org/advisories/{id}.html"),
            },
            "description": a.title(),
            "recommendation": fixed_in(a),
            "published": format!("{}T00:00:00Z", m.date.as_str()),
            "analysis": { "state": v.state, "detail": v.detail },
            "affects": [ {
                "ref": package,
                "versions": [ { "version": e.version.to_string(), "status": match v.state {
                    "not_affected" => "unaffected",
                    "exploitable" => "affected",
                    _ => "unknown",
                } } ],
            } ],
            "properties": props,
        });
        if let Some(j) = v.justification {
            out["analysis"]["justification"] = json!(j);
        }
        let references: Vec<Value> = m
            .aliases
            .iter()
            .map(|x| {
                let mut source = json!({ "name": if x.is_cve() {
                    "CVE"
                } else if x.is_ghsa() {
                    "GitHub"
                } else {
                    "other"
                } });
                if let Some(u) = x.url() {
                    source["url"] = json!(u);
                }
                json!({ "id": x.as_str(), "source": source })
            })
            .collect();
        if !references.is_empty() {
            out["references"] = json!(references);
        }
        if let Some(c) = &m.cvss {
            let vector = c.to_string();
            out["ratings"] = json!([ {
                "method": match vector.get(..8) {
                    Some("CVSS:3.0") => "CVSSv3",
                    Some("CVSS:3.1") => "CVSSv31",
                    Some("CVSS:4.0") => "CVSSv4",
                    _ => "other",
                },
                "score": (c.score() * 10.0).round() / 10.0,
                "severity": c.severity().as_str(),
                "vector": vector,
            } ]);
        }
        out
    }
}

/// `f`, `f and g`, `f, g and h`.
fn list(names: &[&str]) -> String {
    match names.split_last() {
        Some((last, [])) => last.to_string(),
        Some((last, more)) => format!("{} and {last}", more.join(", ")),
        None => String::new(),
    }
}

fn fixed_in(a: &Advisory) -> String {
    let of = a.versions.patched();
    if of.is_empty() {
        return "no version is fixed".into();
    }
    let of: Vec<String> = of.iter().map(ToString::to_string).collect();
    format!("fixed in {}", of.join(" or "))
}
