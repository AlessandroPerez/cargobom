//! The CBOM's `vulnerabilities`: each call that is said to lead to an advisory's function is held
//! to the source as the steps of an occurrence are, and each verdict to what is said for it.

use super::witness::{Span, Written};
use super::*;

/// What a document says of the advisories, by the entry's `bom-ref`.
pub(super) struct Entry {
    pub(super) of: String,
    state: String,
    justification: Option<String>,
    affects: Vec<String>,
    assets: Vec<String>,
    functions: Vec<String>,
    /// What is said of the package's code as a whole.
    whole: Option<String>,
    pub(super) chains: Vec<String>,
}

pub(super) fn entries(doc: &Value) -> Vec<Entry> {
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    list(&doc["vulnerabilities"])
        .iter()
        .map(|v| {
            let text = |x: &Value| x.as_str().unwrap_or_default().to_string();
            let props = |n: &str| -> Vec<String> {
                list(&v["properties"])
                    .iter()
                    .filter(|p| p["name"] == format!("rcbom:advisory:{n}"))
                    .map(|p| text(&p["value"]))
                    .collect()
            };
            Entry {
                of: text(&v["bom-ref"]),
                state: text(&v["analysis"]["state"]),
                justification: v["analysis"]["justification"].as_str().map(str::to_string),
                affects: list(&v["affects"])
                    .iter()
                    .map(|a| text(&a["ref"]))
                    .collect(),
                assets: props("asset"),
                functions: props("function"),
                whole: props("package-code").into_iter().next(),
                chains: props("reached-by"),
            }
        })
        .collect()
}

impl Entry {
    /// The verdict is the one its own statements give: `exploitable` has a function that is
    /// reached, and the calls that lead there; `not_affected` has none that is, nor one left
    /// undecided, unless it is excluded for the platform.
    pub(super) fn check(&self, refs: &HashSet<String>) -> Result<(), String> {
        for r in self.affects.iter().chain(&self.assets) {
            if !refs.contains(r) {
                return Err(format!("no component is `{r}`"));
            }
        }
        let is = |s: &str, what: &str| {
            s.rsplit_once(": ")
                .is_some_and(|(_, a)| a.starts_with(what))
        };
        let reached = self.functions.iter().any(|f| f.contains(": reached in "));
        match self.state.as_str() {
            "exploitable" if !reached => Err("exploitable, and no function is reached".into()),
            "exploitable" if self.chains.is_empty() => {
                Err("exploitable, and no call leads to it".into())
            }
            // (for another platform, or in the lock file only: nothing of the walk is needed)
            "not_affected"
                if self.justification.as_deref() == Some("requires_environment")
                    || self.whole.is_none() =>
            {
                Ok(())
            }
            "not_affected" if reached => Err("not affected, and a function is reached".into()),
            "not_affected" => {
                let out = |s: &str| {
                    is(s, "not reached")
                        || is(s, "not in any artifact")
                        || is(s, "not compiled in this build")
                };
                let whole = format!(": {}", self.whole.as_deref().unwrap_or_default());
                if out(&whole)
                    || !self.functions.is_empty() && self.functions.iter().all(|f| out(f))
                {
                    Ok(())
                } else {
                    Err("not affected, and it is not said that nothing is reached".into())
                }
            }
            "exploitable" | "in_triage" => Ok(()),
            s => Err(format!("a state that is none of the tool's: `{s}`")),
        }
    }
}

impl Files<'_> {
    /// The calls that lead to a function: each is the compiler's record of a position, as an
    /// instantiation's is (`check_via`), in the function the next one calls, and the last is in
    /// the program's own code, or is no call: an attribute of an item of a dependency has the
    /// linker keep it, for what runs before `main`, allocates, or is not Rust's. Between two
    /// calls may be a static, that the first names and whose value holds the second's function.
    pub(super) fn check_chain(&mut self, text: &str) -> Result<(), String> {
        let ctx = split_context(text);
        self.said = said_in(ctx.tags);
        let steps = parts(ctx.details.strip_prefix(ctx.tags).unwrap_or(ctx.details));
        let mut before: Option<(String, PathBuf, usize, usize)> = None;
        let mut kept = false;
        for whole in steps {
            let (part, via) = witness::split_via(whole)?;
            let via = via.ok_or_else(|| {
                format!("`{whole}`: the step does not say what the compiler records there")
            })?;
            let m =
                re!(r"^`([^`]*)` reached from (.*) at ([^\s;]+?):(\d+):(\d+)(?: as `([^`]*)`)?$")
                    .captures(part)
                    .ok_or_else(|| format!("`{part}` cannot be read"))?;
            let (callee, caller, file) = (&m[1], &m[2], &m[3]);
            let (line, col) = (
                m[4].parse::<usize>().unwrap_or(0),
                m[5].parse::<usize>().unwrap_or(0),
            );
            if kept {
                return Err(format!("`{part}`: after what the linker keeps"));
            }
            if let Some((c, ..)) = &before
                && c != callee
            {
                return Err(format!("`{part}`: the call before is in `{c}`"));
            }
            let path = self.resolve(file)?;
            let src = self
                .source(&path)
                .ok_or_else(|| format!("cannot read {file}, named in `{part}`"))?;
            if let Some(t) = m.get(6) {
                witness::reads_at(&src, file, (line, col), Some(t.as_str()), None)?;
            }
            let inner = before
                .as_ref()
                .map_or((path.clone(), line, col), |(_, p, l, c)| {
                    (p.clone(), *l, *c)
                });
            let as_read = self.check_via(
                whole,
                &via,
                caller,
                (file, &path, line, col),
                (&inner.0, inner.1, Some(inner.2)),
            )?;
            // (as its code is written: a macro's, where the macro writes it)
            let written = via.from.clone().unwrap_or_else(|| Written {
                at: Span {
                    file: file.to_string(),
                    start: (line, col),
                    end: via.to,
                },
                text: None,
                line: None,
                steps: Vec::new(),
                within: None,
            });
            match via.kind {
                // (what is cited is what reaches the static: the code names it)
                "static" if as_read && !self.by_macro => {
                    if !self.names_symbol(&written, callee)? {
                        return Err(format!("`{part}`: the code there does not name `{callee}`"));
                    }
                }
                // (the static's or constant's own name)
                "held" if via.caller.is_none() => {
                    return Err(format!("`{part}`: where `{caller}` is named is not said"));
                }
                "held" if as_read && via.from.is_none() => {
                    let word = word_before(&src, line, col);
                    if !matches!(word.as_deref(), Some("static" | "const" | "mut")) {
                        return Err(format!("`{part}`: no static or constant is named there"));
                    }
                }
                "kept" => {
                    kept = true;
                    if caller != rcbom_facts::THE_LINKER {
                        return Err(format!("`{part}`: it is the linker that keeps an item"));
                    }
                    if !self.kept(&written)? {
                        return Err(format!(
                            "`{part}`: no attribute has the linker keep `{callee}`"
                        ));
                    }
                }
                _ if caller == rcbom_facts::THE_LINKER => {
                    return Err(format!("`{part}`: the linker calls nothing"));
                }
                _ => {}
            }
            if as_read
                && src.class.get(line.wrapping_sub(1)).and_then(|c| c.get(col))
                    != Some(&Class::Code)
            {
                return Err(format!("`{part}`: no code at {file}:{line}:{col}"));
            }
            before = Some((caller.to_string(), path, line, col));
        }
        let Some((entry, path, ..)) = before else {
            return Err("no call is cited".into());
        };
        // (where the calls start: in a package of the workspace)
        if !kept && self.man.owner_of(&path).is_none_or(|p| !p.member) {
            return Err(format!(
                "the calls start in `{entry}`, which is not the program's code"
            ));
        }
        Ok(())
    }
}

/// The packages a context says crates are of: `[crate webpki: rustls-webpki 0.103.1]`.
pub(super) fn said_in(tags: &str) -> Vec<(String, Vec<(String, String)>)> {
    re!(r"\[crate ([A-Za-z_]\w*): ([^\[\]]*)\]")
        .captures_iter(tags)
        .map(|m| {
            (
                m[1].to_string(),
                m[2].split(", ")
                    .filter_map(|pv| pv.rsplit_once(' '))
                    .map(|(p, v)| (p.to_string(), v.to_string()))
                    .collect(),
            )
        })
        .collect()
}
