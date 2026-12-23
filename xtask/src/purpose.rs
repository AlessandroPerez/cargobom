//! Scores what a CBOM says a hash or a random draw is for against labels written from the source
//! (`tests/fixtures/purpose/*.tsv`, by the rule in `docs/suite/RULES.md`).
//!
//! `cargo xtask purpose-score CBOM.json...`: the CBOMs `corpus-run` writes for those projects
//! (`<package>-<version>.cbom.json`). Each reachable call that hashes or draws and has a label
//! counts once. A definite answer that is not the label is WRONG, and fails the task;
//! `undetermined` never is. Lines of a labels file: the place
//! (`<package>-<version>/<file>:<line>` in a dependency, `<package>-<version>:<file>:<line>` in
//! the project itself, `*` for any text), a letter and the reason:
//! - `S`, `N`: there for security, or not;
//! - `D`: it depends on who uses the library, and nothing in it says;
//! - `A`: either answer can be defended.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::Value;

use crate::root;

struct Label {
    place: Regex,
    exact: bool,
    is: char,
    why: String,
}

fn labels() -> Result<Vec<Label>> {
    let dir = root().join("tests/fixtures/purpose");
    let mut out = Vec::new();
    // (`labels.tsv`: the packages of projects.toml; `labels2.tsv`: programs that use digests
    // and random numbers as names)
    let all = std::fs::read_to_string(dir.join("labels.tsv"))?
        + &std::fs::read_to_string(dir.join("labels2.tsv"))?;
    for line in all.lines() {
        let mut parts = line.splitn(3, '\t');
        let (Some(place), Some(is), Some(why)) = (parts.next(), parts.next(), parts.next()) else {
            bail!("not a label: {line}");
        };
        let is = is.chars().next().filter(|c| "SNDA".contains(*c));
        let any = place.split('*').map(regex::escape).collect::<Vec<_>>();
        out.push(Label {
            place: Regex::new(&format!("^{}$", any.join(".*")))?,
            exact: !place.contains('*'),
            is: is.with_context(|| format!("no such label: {line}"))?,
            why: why.to_string(),
        });
    }
    // (a place named in full says more than a pattern)
    out.sort_by_key(|l| !l.exact);
    Ok(out)
}

pub fn run(args: &[String]) -> Result<()> {
    if args.is_empty() {
        bail!("usage: cargo xtask purpose-score CBOM.json...");
    }
    let labels = labels()?;
    let package = Regex::new(r"^[\w.+-]+-\d+\.\d+\.\d+[^/]*/")?;
    let does = Regex::new(r"; use: (digest|generate)\b")?;
    let says = Regex::new(r"; purpose: ([a-z-]+)")?;
    let mut table: BTreeMap<(char, String), usize> = BTreeMap::new();
    let mut wrong = 0;
    for arg in args {
        let file = Path::new(arg).file_name().unwrap_or_default();
        let file = file.to_string_lossy();
        let project = file.trim_end_matches(".json").trim_end_matches(".cbom");
        let bom: Value = serde_json::from_str(&std::fs::read_to_string(arg)?)
            .with_context(|| format!("reading {arg}"))?;
        let mut seen = BTreeSet::new();
        for c in bom["components"].as_array().into_iter().flatten() {
            let primitive = &c["cryptoProperties"]["algorithmProperties"]["primitive"];
            if !["hash", "xof", "drbg"].contains(&primitive.as_str().unwrap_or_default()) {
                continue;
            }
            for o in c["evidence"]["occurrences"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let context = o["additionalContext"].as_str().unwrap_or_default();
                let call = context.contains("[reachable]") && context.contains("[call]");
                let (true, true) = (call, does.is_match(context)) else {
                    continue;
                };
                let at = o["location"].as_str().unwrap_or_default();
                let own = if package.is_match(at) {
                    String::new()
                } else {
                    format!("{project}:")
                };
                let place = format!("{own}{at}:{}", o["line"]);
                let symbol = o["symbol"].as_str().unwrap_or_default().to_string();
                let Some(l) = labels.iter().find(|l| l.place.is_match(&place)) else {
                    continue;
                };
                let answer = says
                    .captures(context)
                    .map_or("none", |m| m.get(1).unwrap().as_str());
                if !seen.insert((place.clone(), symbol, answer.to_string())) {
                    continue;
                }
                *table.entry((l.is, answer.to_string())).or_default() += 1;
                let bad = match (l.is, answer) {
                    (_, "none") => true,
                    ('S', a) => a == "non-security",
                    ('N', a) => a == "security",
                    ('D', a) => a != "undetermined",
                    _ => false,
                };
                if bad {
                    wrong += 1;
                    println!("WRONG {place}: {answer}, labelled {} ({})", l.is, l.why);
                }
            }
        }
    }
    let count = |is: char, answer: &str| table.get(&(is, answer.into())).copied().unwrap_or(0);
    println!("| label | security | non-security | undetermined |\n|---|---|---|---|");
    for (is, name) in [
        ('S', "for security"),
        ('N', "not for security"),
        ('D', "depends on the library's user"),
        ('A', "arguable"),
    ] {
        let n = ["security", "non-security", "undetermined"].map(|a| count(is, a));
        println!("| {name} | {} | {} | {} |", n[0], n[1], n[2]);
    }
    let right = count('S', "security") + count('N', "non-security");
    let all = |is: char| {
        table
            .iter()
            .filter(|(k, _)| k.0 == is)
            .map(|(_, n)| n)
            .sum::<usize>()
    };
    println!(
        "\n{right} of {} decided as labelled, {wrong} wrong",
        all('S') + all('N')
    );
    if wrong > 0 {
        bail!("{wrong} purposes are not as labelled");
    }
    Ok(())
}
