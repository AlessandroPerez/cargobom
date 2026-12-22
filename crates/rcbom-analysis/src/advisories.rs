//! What Layer 4 (`rcbom-vuln`) takes from this layer: the calls that lead to a function, written
//! as an occurrence's details are, and what its verdicts add to the CBOM.

use super::*;
use rcbom_facts::{Edge, ViaStep};
use serde_json::Value;

/// What the advisories add to the CBOM.
#[derive(Default)]
pub struct Advisories {
    /// The document's `vulnerabilities`.
    pub entries: Vec<Value>,
    /// The packages of the build an advisory is of, components like the crypto packages, with
    /// the properties an advisory gives them (`rcbom:advisory:unmaintained`).
    pub packages: BTreeMap<rcbom_manifest::PackageId, Vec<(String, String)>>,
    /// Those of `Cargo.lock` alone (name, version): excluded components.
    pub not_built: Vec<(String, String)>,
    /// Of the run, for the document's metadata.
    pub run: Vec<(String, String)>,
    pub notes: Vec<String>,
    /// For the log.
    pub summary: String,
}

/// The calls that lead to a function, from its own caller to the entry point.
#[derive(Clone, Debug, Default)]
pub struct Chain {
    /// `` `f` reached from g at F:L:C as `..` (..); `g` reached from main at .. ``
    pub text: String,
    /// The positions it cites.
    pub at: Vec<(String, usize, usize)>,
}

/// The chain to `function` that the walk of `facts`' crate found. The calls inside the standard
/// library are left out: a function it runs (a closure given to `Iterator::for_each`, a
/// `Display` that `format!` calls) is reached from the code that calls into it, there.
pub fn chain(
    man: &Manifest,
    facts: &CrateFacts,
    an: &Analysis,
    function: &str,
    steps: &[ViaStep],
) -> Chain {
    let cwd = PathBuf::from(&facts.krate.cwd);
    let named = |f: &str| {
        let p = PathBuf::from(f);
        man.location(&if p.is_absolute() { p } else { cwd.join(p) })
    };
    let mut out = Chain::default();
    let mut parts = Vec::new();
    let mut callee = short(function);
    // the function of the standard library the steps left out lead back to
    let mut through: Option<String> = None;
    for v in steps {
        let caller = short(&v.caller);
        let location = named(&v.span.file);
        if v.span.line == 0 || location.starts_with("/rustc/") {
            through = Some(caller);
            continue;
        }
        let mut v = v.clone();
        if let Some(std) = through.take()
            && let Some(Edge::Call { named }) = &mut v.edge
            && named.is_empty()
        {
            *named = std;
        }
        let text = v
            .text
            .as_ref()
            .filter(|t| !t.contains('`') && !t.contains(';'))
            .map(|t| format!(" as `{t}`"))
            .unwrap_or_default();
        let col = v.span.col.saturating_sub(1);
        parts.push(format!(
            "`{callee}` reached from {caller} at {location}:{}:{col}{text}{}",
            v.span.line,
            witness::via(&v, &callee, &short, &named)
        ));
        out.at.push((location, v.span.line, col));
        callee = caller;
    }
    // (which package a crate named is of, where two of the build share the name, before the
    // calls: as an occurrence says it)
    let text = parts.join("; ");
    out.text = format!(
        "{} {}",
        cbom::crate_tags(&text, &an.crate_versions),
        rcbom_facts::real(&text)
    )
    .trim_start()
    .to_string();
    out
}

/// The assets (`bom-ref`) an advisory on a package bears on: those the package provides, those
/// its code uses (the AES-GCM of cookie's private jar), and those whose use is among the calls
/// `at` that lead to the code at fault.
pub fn assets_of(
    an: &Analysis,
    (name, version): (&str, &str),
    at: &BTreeSet<(String, usize, usize)>,
) -> Vec<String> {
    let refs = cbom::asset_refs(an);
    let mut out: Vec<String> = an
        .assets
        .iter()
        .filter(|(_, a)| {
            a.providers.iter().any(|(n, v)| n == name && v == version)
                || a.occurrences.iter().any(|o| {
                    o.package.0 == name && o.package.1 == version
                        || at.contains(&(o.location.clone(), o.line, o.offset))
                })
        })
        .map(|(k, _)| refs[k].clone())
        .collect();
    out.sort();
    out.dedup();
    out
}
