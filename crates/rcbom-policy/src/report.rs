//! A judgement as JSON, as Markdown and as SARIF, which code hosts and editors show at the lines
//! it is about.

use crate::{Asset, At, Judged, Use, Verdict};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write;

pub fn place(at: &At) -> String {
    if at.line == 0 {
        at.file.clone()
    } else {
        format!("{}:{}", at.file, at.line)
    }
}

/// `decided for the uses it reaches`, and what else there is to say of one.
fn standing(u: &Use) -> Option<&'static str> {
    if !u.reachable {
        Some("not reached from the program's entry points")
    } else if u.possible {
        Some("by an algorithm that only may be the one used")
    } else {
        None
    }
}

impl Judged<'_> {
    fn label(&self, level: u32) -> &str {
        &self.policy.level(level).label
    }

    fn assessed(&self, id: Option<u32>) -> Option<&str> {
        id.map(|id| self.policy.assessment(id).label.as_str())
    }

    fn why(&self, rule: Option<usize>) -> String {
        match rule {
            Some(i) => self.policy.rules[i].description.clone(),
            None => "no rule of the policy is about it".into(),
        }
    }

    fn uses(&self) -> impl Iterator<Item = (&Asset, &Use, &Verdict)> {
        let all = self.assets.iter();
        all.flat_map(|(a, uses)| uses.iter().map(move |(u, v)| (*a, *u, v)))
    }

    /// The assessment level of what is as it should be.
    fn best(&self) -> u32 {
        let all = self.policy.assessment_levels.iter().map(|a| a.id);
        all.min().unwrap_or(0)
    }
}

pub fn location(at: &At) -> Value {
    json!({ "file": at.file, "line": at.line, "offset": at.column, "symbol": at.symbol,
            "function": at.function })
}

pub fn verdict(j: &Judged, v: &Verdict) -> Value {
    let level = |l: u32| {
        json!({ "id": l, "label": j.label(l),
                "assessment": j.assessed(Some(j.policy.level(l).assessment_level)) })
    };
    let rule = |r: Option<usize>| match r {
        Some(i) => json!({ "number": i + 1, "description": j.policy.rules[i].description }),
        None => Value::Null,
    };
    match v {
        Verdict::Decided { level: l, rule: r } => json!({ "level": level(*l), "rule": rule(*r) }),
        Verdict::Open { may, missing } => json!({
            "may": may.iter().map(|(l, r)| json!({ "level": level(*l), "rule": rule(*r) }))
                .collect::<Vec<_>>(),
            "missing": missing,
        }),
    }
}

/// A verdict in words.
pub fn says(j: &Judged, v: &Verdict) -> String {
    match v {
        Verdict::Decided { level, rule } => format!("{}. {}", j.label(*level), j.why(*rule)),
        Verdict::Open { may, missing } => {
            let labels: Vec<&str> = may.iter().map(|(l, _)| j.label(*l)).collect();
            format!(
                "{}, as it is not known: {}. {}",
                labels.join(" or "),
                missing.join("; "),
                j.why(may[0].1)
            )
        }
    }
}

pub fn json(j: &Judged) -> Value {
    let (decided, at_worst) = j.assessment();
    let assets: Vec<Value> = j
        .assets
        .iter()
        .map(|(a, uses)| {
            let uses: Vec<Value> = uses
                .iter()
                .map(|(u, v)| {
                    json!({
                        "location": u.at.as_ref().map(location),
                        "use": u.does,
                        "reachable": u.reachable,
                        "possible": u.possible,
                        "verdict": verdict(j, v),
                    })
                })
                .collect();
            json!({ "name": a.name, "bom-ref": a.reference, "type": a.kind, "uses": uses,
                    "judged-as-part-of-another": a.parts })
        })
        .collect();
    json!({
        "policy": { "id": j.policy.id, "name": j.policy.name, "source": j.policy.source },
        "date": j.day.to_string(),
        "assessment": { "decided": j.assessed(decided), "at-worst": j.assessed(at_worst) },
        "rules-not-in-force": j.not_in_force.iter().map(|i| i + 1).collect::<Vec<_>>(),
        "assets": assets,
    })
}

pub fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// The places of a row: the first few, and how many more.
fn places(uses: &[&Use]) -> String {
    const SHOWN: usize = 3;
    let mut at: Vec<String> = uses
        .iter()
        .filter_map(|u| u.at.as_ref())
        .map(place)
        .collect();
    at.dedup();
    let more = at.len().saturating_sub(SHOWN);
    at.truncate(SHOWN);
    let mut out = at
        .iter()
        .map(|p| format!("`{p}`"))
        .collect::<Vec<_>>()
        .join(", ");
    if more > 0 {
        write!(out, " and {more} more").unwrap();
    }
    if out.is_empty() {
        out.push_str("the CBOM gives no place");
    }
    out
}

pub fn markdown(j: &Judged) -> String {
    let mut out = String::new();
    let (decided, at_worst) = j.assessment();
    let w = &mut out;
    writeln!(w, "# {}\n", j.policy.name).unwrap();
    if let Some(s) = &j.policy.source {
        writeln!(
            w,
            "Policy `{}`, from {s}. Judged as of {}.\n",
            j.policy.id, j.day
        )
        .unwrap();
    } else {
        writeln!(w, "Policy `{}`. Judged as of {}.\n", j.policy.id, j.day).unwrap();
    }
    match (j.assessed(decided), j.assessed(at_worst)) {
        (Some(d), Some(m)) if d == m => writeln!(w, "**Assessment: {d}.**\n").unwrap(),
        (Some(d), Some(m)) => writeln!(
            w,
            "**Assessment: {d}, by what is decided; {m} at worst, with what is open.**\n"
        )
        .unwrap(),
        (None, Some(m)) => {
            writeln!(w, "**Assessment: open; {m} at worst.**\n").unwrap();
        }
        _ => writeln!(
            w,
            "**Nothing to judge: the CBOM has no use of an asset.**\n"
        )
        .unwrap(),
    }

    // by level, the worst first: how many uses, and which
    let mut levels: Vec<u32> = j.policy.compliance_levels.iter().map(|l| l.id).collect();
    levels.sort_by_key(|l| std::cmp::Reverse(j.policy.rank(*l)));
    writeln!(w, "| level | uses | only possible | not reached |").unwrap();
    writeln!(w, "|---|---|---|---|").unwrap();
    let mut row = |label: &str, pick: &dyn Fn(&Verdict) -> bool| {
        let (mut of, mut possible, mut dead) = (0, 0, 0);
        for (_, u, _) in j.uses().filter(|(_, _, v)| pick(v)) {
            *(match (u.reachable, u.possible) {
                (false, _) => &mut dead,
                (_, true) => &mut possible,
                _ => &mut of,
            }) += 1;
        }
        writeln!(w, "| {} | {of} | {possible} | {dead} |", cell(label)).unwrap();
    };
    for l in &levels {
        let is = |v: &Verdict| matches!(v, Verdict::Decided { level, .. } if level == l);
        row(j.label(*l), &is);
    }
    row("open", &|v| matches!(v, Verdict::Open { .. }));

    for l in &levels {
        let mut rows: BTreeMap<_, Vec<&Use>> = BTreeMap::new();
        for (a, u, v) in j.uses() {
            if let Verdict::Decided { level, rule } = v
                && level == l
            {
                let row = (standing(u), &a.name, u.does.as_deref(), *rule);
                rows.entry(row).or_default().push(u);
            }
        }
        if rows.is_empty() {
            continue;
        }
        let of = j.policy.level(*l);
        writeln!(w, "\n## {}\n\n{}.\n", of.label, of.description).unwrap();
        writeln!(w, "| asset | use | where | why |\n|---|---|---|---|").unwrap();
        for ((standing, name, does, rule), uses) in rows {
            let mut why = j.why(rule);
            if let Some(s) = standing {
                write!(why, " ({s})").unwrap();
            }
            writeln!(
                w,
                "| {} | {} | {} | {} |",
                cell(name),
                does.unwrap_or(""),
                cell(&places(&uses)),
                cell(&why)
            )
            .unwrap();
        }
    }
    let mut rows: BTreeMap<_, Vec<&Use>> = BTreeMap::new();
    for (a, u, v) in j.uses() {
        if let Verdict::Open { may, missing } = v {
            let row = (standing(u), &a.name, u.does.as_deref(), may, missing);
            rows.entry(row).or_default().push(u);
        }
    }
    if !rows.is_empty() {
        writeln!(w, "\n## For an analyst\n").unwrap();
        writeln!(
            w,
            "The CBOM does not say all that the rules ask for, and the level depends on it.\n"
        )
        .unwrap();
        writeln!(
            w,
            "| asset | use | where | may be | not known |\n|---|---|---|---|---|"
        )
        .unwrap();
        for ((standing, name, does, may, missing), uses) in rows {
            let may: Vec<&str> = may.iter().map(|(l, _)| j.label(*l)).collect();
            let mut missing = missing.join("; ");
            if let Some(s) = standing {
                write!(missing, " ({s})").unwrap();
            }
            writeln!(
                w,
                "| {} | {} | {} | {} | {} |",
                cell(name),
                does.unwrap_or(""),
                cell(&places(&uses)),
                cell(&may.join(" or ")),
                cell(&missing)
            )
            .unwrap();
        }
    }
    let parts: usize = j.assets.iter().map(|(a, _)| a.parts).sum();
    if parts > 0 {
        writeln!(
            w,
            "\n{parts} occurrences are a part of another algorithm (the hash of an HMAC), and are \
             judged as that algorithm."
        )
        .unwrap();
    }
    if !j.not_in_force.is_empty() {
        writeln!(
            w,
            "\n{} of the policy's {} rules are not in force on {}.",
            j.not_in_force.len(),
            j.policy.rules.len(),
            j.day
        )
        .unwrap();
    }
    out
}

/// A path as a URI has it.
fn uri(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/+@=,".contains(&b) {
            out.push(b as char);
        } else {
            write!(out, "%{b:02X}").unwrap();
        }
    }
    out
}

/// Where the version begins in the name of a package's directory, `<package>-<version>`.
pub fn version_at(directory: &str) -> Option<usize> {
    let mut all = directory.match_indices('-').map(|(i, _)| i + 1);
    all.find(|i| {
        let mut n = directory[*i..].splitn(3, '.');
        let number = |p: Option<&str>| {
            p.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        };
        number(n.next())
            && number(n.next())
            && n.next()
                .is_some_and(|p| p.starts_with(|c: char| c.is_ascii_digit()))
    })
}

/// Is the path one of a dependency's, `<package>-<version>/..`?
pub fn dependency(path: &str) -> bool {
    path.split_once('/')
        .is_some_and(|(first, _)| version_at(first).is_some())
}

pub fn sarif(j: &Judged) -> Value {
    let (best, worst) = (
        j.best(),
        j.policy.assessment_levels.iter().map(|a| a.id).max(),
    );
    let id = |rule: Option<usize>| match rule {
        Some(i) => format!("{}/{}", j.policy.id, i + 1),
        None => format!("{}/default", j.policy.id),
    };
    let mut used = BTreeMap::new();
    let mut results = Vec::new();
    for (a, u, v) in j.uses() {
        let (level, decided) = v.worst();
        let assessment = j.policy.level(level).assessment_level;
        if assessment == best {
            continue;
        }
        let rule = match v {
            Verdict::Decided { rule, .. } => *rule,
            Verdict::Open { may, .. } => may[0].1,
        };
        let mut text = format!("{}: {}", a.name, says(j, v));
        if let Some(s) = standing(u) {
            write!(text, " ({s})").unwrap();
        }
        used.insert(rule, id(rule));
        let severity = if !decided || standing(u).is_some() {
            "note"
        } else if Some(assessment) == worst {
            "error"
        } else {
            "warning"
        };
        let mut result = json!({
            "ruleId": id(rule),
            "level": severity,
            "message": { "text": text },
        });
        if let Some(at) = &u.at {
            let mut file = json!({ "uri": uri(&at.file) });
            if dependency(&at.file) {
                file["uriBaseId"] = json!("DEPENDENCIES");
            }
            let mut physical = json!({ "artifactLocation": file });
            if at.line > 0 {
                physical["region"] = json!({ "startLine": at.line, "startColumn": at.column + 1 });
            }
            let mut location = json!({ "physicalLocation": physical });
            if let Some(f) = &at.function {
                location["logicalLocations"] = json!([ { "fullyQualifiedName": f } ]);
            }
            result["locations"] = json!([location]);
        }
        results.push(result);
    }
    let rules: Vec<Value> = used
        .iter()
        .map(|(r, id)| json!({ "id": id, "shortDescription": { "text": j.why(*r) } }))
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [ {
            "tool": { "driver": {
                "name": "cargo-cbom",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            } },
            "originalUriBaseIds": { "DEPENDENCIES": { "description": {
                "text": "where cargo keeps the sources of the build's packages, each in a \
                         directory `<package>-<version>`",
            } } },
            "columnKind": "unicodeCodePoints",
            "results": results,
        } ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whose_file_it_is() {
        for (path, is) in [
            ("ring-0.17.14/src/aead.rs", true),
            ("rsa-0.10.0-rc.18/src/lib.rs", true),
            ("x-wing-0.1.0/src/lib.rs", true),
            ("crates/a-1/src/lib.rs", false),
            ("src/main.rs", false),
        ] {
            assert_eq!(dependency(path), is, "{path}");
        }
        assert_eq!(uri("a b/ç.rs"), "a%20b/%C3%A7.rs");
    }
}
