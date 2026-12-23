//! What an occurrence says it is there for (Layer 3): each use it cites is held to the source
//! as the compiler records it, an operation it names is one the CBOM has there, and the label is
//! the one its own statements give. And whether a key exchange is half of a hybrid, likewise.

use super::*;

/// How a use names an operation whose algorithm is not known.
const UNKNOWN: &str = "an unknown algorithm";

/// Is a detail one of those that say what the operation is for?
pub(super) fn detail(part: &str) -> bool {
    let purpose = ["purpose: ", "used: ", "used ", "because "];
    let hybrid = [
        "hybrid: ",
        "mixed: ",
        "mixed ",
        "also: ",
        "also ",
        "not followed: ",
    ];
    purpose.iter().chain(&hybrid).any(|p| part.starts_with(p))
}

impl Files<'_> {
    pub(super) fn check_purpose(&mut self, details: &str) -> Result<(), String> {
        let all = parts(details);
        let mut label = None;
        let (mut uses, mut because) = (Vec::new(), 0);
        for part in &all {
            if let Some(l) = part.strip_prefix("purpose: ") {
                if label.replace(l).is_some() {
                    return Err("its purpose is said twice".into());
                }
            } else if let Some(u) = part.strip_prefix("used: ") {
                uses.push(u);
            } else if part.starts_with("because ") {
                because += 1;
            }
        }
        let Some(label) = label else {
            return if uses.is_empty() && because == 0 {
                Ok(())
            } else {
                Err("a use of its result is cited, and no purpose".into())
            };
        };
        for u in &uses {
            let m = re!(r"^(.*?) at ([^\s;]+?:\d+:\d+-\d+:\d+.*)$")
                .captures(u)
                .ok_or_else(|| format!("`{u}`: where it is used cannot be read"))?;
            let (what, record) = (&m[1], &m[2]);
            self.check_place(record)?;
            // an operation of the CBOM's, by its name
            let what = what.strip_prefix("may be ").unwrap_or(what);
            if let Some(name) = what.strip_prefix("given to ")
                && !name.starts_with('`')
            {
                let name = match name.split(" as ").next().unwrap_or(name) {
                    UNKNOWN => "unknown",
                    n => n,
                };
                let w = witness::written_whole(record).ok_or("a use that cannot be read")?;
                let at = (w.at.file.clone(), w.at.start.0, w.at.start.1);
                let there = self.at_pos.get(&at).into_iter().flatten();
                if !there.into_iter().any(|i| self.occs[*i].component == name) {
                    return Err(format!("`{u}`: the CBOM has no {name} there"));
                }
            }
        }
        // (one that may be is no reason for `security`, and where it would be there for security
        // the purpose is open)
        let certain = |u: &&str| !u.starts_with("may be ");
        let open = |u: &&str| {
            let may = u.strip_prefix("may be ");
            let u = may.unwrap_or(u);
            ["compared at ", "branched on at ", "returned "]
                .iter()
                .any(|p| u.starts_with(p))
                || u.starts_with("given to `")
                || u.starts_with("given to ")
                    && [" as data at ", " as what it derives from at "]
                        .iter()
                        .any(|p| u.contains(p))
                || may.is_some()
                    && [
                        "given to ",
                        "compared in constant time",
                        "authenticated beside a message",
                    ]
                    .iter()
                    .any(|p| u.starts_with(p))
        };
        match label {
            "security" if because == 1 && uses.is_empty() => Ok(()),
            "security"
                if because == 0
                    && !uses.is_empty()
                    && uses.iter().all(|u| certain(u) && !open(u)) =>
            {
                Ok(())
            }
            "non-security" if because == 0 && !uses.is_empty() && !uses.iter().any(&open) => Ok(()),
            "undetermined" if because > 0 || uses.iter().any(&open) => Ok(()),
            "security" | "non-security" | "undetermined" => Err(format!(
                "its purpose is said to be {label}, which its uses do not give"
            )),
            l => Err(format!("a purpose that is none of the tool's: `{l}`")),
        }
    }

    /// A key exchange said to be half of a hybrid: each place where its secret comes together
    /// with a KEM's, or goes also, is held to the source, with the operation the CBOM has there;
    /// the KEM is one of the CBOM's that it gives a security category; and the label is the one
    /// these statements give.
    pub(super) fn check_hybrid(&mut self, details: &str) -> Result<(), String> {
        let (mut label, mut mixed, mut also) = (None, Vec::new(), Vec::new());
        let mut open = false;
        for part in parts(details) {
            if let Some(l) = part.strip_prefix("hybrid: ") {
                if label.replace(l.to_string()).is_some() {
                    return Err("whether it is half of a hybrid is said twice".into());
                }
            } else if let Some(u) = part.strip_prefix("mixed: ") {
                mixed.push(u.to_string());
            } else if let Some(u) = part.strip_prefix("also: ") {
                also.push(u.to_string());
            } else if part.starts_with("not followed: ") {
                open = true;
            }
        }
        let Some(label) = label else {
            return if mixed.is_empty() && also.is_empty() && !open {
                Ok(())
            } else {
                Err("where its secret is mixed is cited, and not what follows".into())
            };
        };
        if mixed.is_empty() {
            return Err("half of a hybrid, and its secret is mixed nowhere".into());
        }
        for u in mixed.iter().chain(&also) {
            let m = re!(r"^(.*?) at ([^\s;]+?:\d+:\d+-\d+:\d+.*)$")
                .captures(u)
                .ok_or_else(|| format!("`{u}`: where it is cannot be read"))?;
            let (what, record) = (&m[1], &m[2]);
            self.check_place(record)?;
            let w = witness::written_whole(record).ok_or("a use that cannot be read")?;
            let at = (w.at.file.clone(), w.at.start.0, w.at.start.1);
            let there = |files: &Self, name: &str| {
                let all = files.at_pos.get(&at).into_iter().flatten();
                all.into_iter().any(|i| files.occs[*i].component == name)
            };
            let what = what.strip_prefix("may be ").unwrap_or(what);
            let what = match what.strip_prefix("if at all, ") {
                Some(_) if label != "yes" => {
                    return Err(format!("`{u}`: that it is mixed at all is not known"));
                }
                Some(w) => w,
                None => what,
            };
            let to = match what.strip_prefix("with ") {
                Some(rest) => {
                    let (kems, to) = rest
                        .split_once(", given to ")
                        .ok_or_else(|| format!("`{u}`: to what it is given cannot be read"))?;
                    for kem in kems.split(" or ") {
                        if !self.post_quantum.contains(kem) {
                            return Err(format!("`{u}`: the CBOM has no post-quantum KEM {kem}"));
                        }
                    }
                    Some(to)
                }
                None => what
                    .strip_prefix("given to ")
                    .filter(|n| !n.starts_with('`')),
            };
            for name in to.into_iter().flat_map(|t| t.split(" or ")) {
                let known = if name == UNKNOWN { "unknown" } else { name };
                if !there(self, known) {
                    return Err(format!("`{u}`: the CBOM has no {name} there"));
                }
            }
        }
        let certain = also.iter().any(|u| !u.starts_with("may be "));
        match label.as_str() {
            "yes" if also.is_empty() && !open => Ok(()),
            "in part" if certain => Ok(()),
            "undetermined" if !certain && (open || !also.is_empty()) => Ok(()),
            l => Err(format!(
                "it is said to be half of a hybrid ({l}), which its statements do not give"
            )),
        }
    }
}
