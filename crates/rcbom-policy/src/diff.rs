//! What changes in the uses of cryptography from one CBOM to another, for a pull request: the
//! uses that are new, those that are gone, and those of which something else is said. A use is
//! the same one where the same function makes the same call for the same algorithm: a line that
//! moved is no change.

use crate::facts::{Asset, Cbom, Use};
use crate::{Judged, Verdict, report};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write;

type Key<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str);
type Row<'a> = (&'a Asset, &'a Use, Option<&'a Verdict>);

pub struct Changes<'a> {
    pub added: Vec<Row<'a>>,
    pub removed: Vec<Row<'a>>,
    /// The use as it is now, and what was said of it and is.
    pub changed: Vec<(Row<'a>, String, String)>,
}

fn key<'a>(a: &'a Asset, u: &'a Use) -> Key<'a> {
    let at = u.at.as_ref();
    let text = |s: Option<&'a str>| s.unwrap_or_default();
    (
        a.name.as_str(),
        text(at.map(|at| at.file.as_str())),
        text(at.and_then(|at| at.function.as_deref())),
        text(at.map(|at| at.symbol.as_str())),
        text(u.does.as_deref()),
    )
}

/// The uses of a CBOM by what makes them the same, in the order of the source.
fn by_key<'a>(rows: impl Iterator<Item = Row<'a>>) -> BTreeMap<Key<'a>, Vec<Row<'a>>> {
    let mut out: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for r in rows {
        out.entry(key(r.0, r.1)).or_default().push(r);
    }
    for rows in out.values_mut() {
        rows.sort_by_key(|(_, u, _)| u.at.as_ref());
    }
    out
}

impl<'a> Changes<'a> {
    pub fn of(old: &'a Cbom, new: &'a Judged<'a>) -> Changes<'a> {
        let before = old.assets.iter();
        let mut before = by_key(before.flat_map(|a| a.uses.iter().map(move |u| (a, u, None))));
        let now = new.assets.iter();
        let now = by_key(now.flat_map(|(a, us)| us.iter().map(move |(u, v)| (*a, *u, Some(v)))));
        let mut out = Changes {
            added: Vec::new(),
            removed: Vec::new(),
            changed: Vec::new(),
        };
        for (k, mut rows) in now {
            let mut was = before.remove(&k).unwrap_or_default();
            // (of several alike, those of which the same is said are the same)
            rows.retain(|r| {
                let same = was.iter().position(|w| w.1.said() == r.1.said());
                same.map(|i| was.remove(i)).is_none()
            });
            let both = was.len().min(rows.len());
            for (w, r) in was.drain(..both).zip(rows.drain(..both)) {
                out.changed.push((r, w.1.said(), r.1.said()));
            }
            out.removed.extend(was);
            out.added.extend(rows);
        }
        out.removed.extend(before.into_values().flatten());
        out
    }

    /// The new uses, and those of which something else is said, as a judgement of their own.
    pub fn judged(&self, of: &Judged<'a>) -> Judged<'a> {
        let mut assets: Vec<(&Asset, Vec<(&Use, Verdict)>)> = Vec::new();
        for (a, u, v) in self
            .added
            .iter()
            .chain(self.changed.iter().map(|(r, ..)| r))
        {
            let Some(v) = v else { continue };
            let one = (*u, (*v).clone());
            match assets.iter_mut().find(|(b, _)| std::ptr::eq(*b, *a)) {
                Some((_, uses)) => uses.push(one),
                None => assets.push((*a, vec![one])),
            }
        }
        Judged {
            policy: of.policy,
            day: of.day.clone(),
            assets,
            not_in_force: of.not_in_force.clone(),
        }
    }

    pub fn json(&self, policy: Option<&Judged>) -> Value {
        let row = |(a, u, v): &Row| {
            let mut out = json!({
                "asset": a.name,
                "use": u.does,
                "reachable": u.reachable,
                "location": u.at.as_ref().map(report::location),
            });
            if let (Some(j), Some(v)) = (policy, v) {
                out["verdict"] = report::verdict(j, v);
            }
            out
        };
        json!({
            "added": self.added.iter().map(row).collect::<Vec<_>>(),
            "removed": self.removed.iter().map(row).collect::<Vec<_>>(),
            "changed": self.changed.iter().map(|(r, was, is)| {
                let mut out = row(r);
                out["was"] = json!(was);
                out["is"] = json!(is);
                out
            }).collect::<Vec<_>>(),
        })
    }

    pub fn markdown(&self, policy: Option<&Judged>) -> String {
        let mut out = String::new();
        let w = &mut out;
        writeln!(
            w,
            "# Changes in the use of cryptography\n\n{} new, {} gone, {} changed.",
            self.added.len(),
            self.removed.len(),
            self.changed.len()
        )
        .unwrap();
        let says = |v: Option<&Verdict>| match (policy, v) {
            (Some(j), Some(v)) => report::says(j, v),
            _ => String::new(),
        };
        let cells = |(a, u, _): &Row| {
            let at = u.at.as_ref();
            format!(
                "| {} | {} | {} |",
                report::cell(&a.name),
                u.does.as_deref().unwrap_or(""),
                at.map_or_else(String::new, |at| format!("`{}`", report::place(at)))
            )
        };
        for (title, rows) in [("New", &self.added), ("Gone", &self.removed)] {
            if rows.is_empty() {
                continue;
            }
            let judged = policy.is_some() && title == "New";
            let more = if judged {
                (" policy |", "---|")
            } else {
                ("", "")
            };
            writeln!(w, "\n## {title}\n\n| asset | use | where |{}", more.0).unwrap();
            writeln!(w, "|---|---|---|{}", more.1).unwrap();
            for r in rows {
                let last = if judged {
                    format!(" {} |", report::cell(&says(r.2)))
                } else {
                    String::new()
                };
                writeln!(w, "{}{last}", cells(r)).unwrap();
            }
        }
        if !self.changed.is_empty() {
            writeln!(w, "\n## Changed\n\n| asset | use | where | was | is |").unwrap();
            writeln!(w, "|---|---|---|---|---|").unwrap();
            for (r, was, is) in &self.changed {
                writeln!(
                    w,
                    "{} {} | {} |",
                    cells(r),
                    report::cell(was),
                    report::cell(is)
                )
                .unwrap();
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Day, Policy};

    fn cbom(uses: &[(&str, u64, &str)]) -> Cbom {
        let assets: Vec<Value> = uses
            .iter()
            .map(|(name, line, said)| {
                json!({ "type": "cryptographic-asset", "name": name,
                    "cryptoProperties": { "assetType": "algorithm" },
                    "evidence": { "occurrences": [ { "location": "src/main.rs", "line": line,
                        "symbol": "digest",
                        "additionalContext": format!("[reachable] [call] in main; use: digest; {said}")
                    } ] } })
            })
            .collect();
        Cbom::read(&json!({ "bomFormat": "CycloneDX", "components": assets })).unwrap()
    }

    #[test]
    fn a_line_that_moved_is_no_change() {
        let policy = Policy::none();
        let secure = "purpose: security; used: x";
        let old = cbom(&[
            ("SHA-1", 3, secure),
            ("MD5", 4, secure),
            ("SHA-256", 5, secure),
        ]);
        let new = cbom(&[
            ("SHA-1", 30, secure),
            ("SHA-256", 6, "purpose: non-security; used: y"),
            ("SHA-512", 7, secure),
        ]);
        let judged = policy.evaluate(&new, "2026-12-22".parse::<Day>().unwrap());
        let c = Changes::of(&old, &judged);
        let names = |r: &[Row]| r.iter().map(|r| r.0.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&c.added), ["SHA-512"]);
        assert_eq!(names(&c.removed), ["MD5"]);
        assert_eq!(c.changed.len(), 1);
        assert_eq!(c.changed[0].1, "reachable, purpose security");
        assert_eq!(c.changed[0].2, "reachable, purpose non-security");
    }
}
