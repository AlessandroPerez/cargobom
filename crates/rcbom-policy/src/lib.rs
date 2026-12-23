//! Layer 5: what a policy says of each use of cryptography in a CBOM. The CBOM is all that is
//! read, so that any CycloneDX CBOM can be judged, and a use is judged by what the CBOM says of
//! it: what it does, whether it is there for security, where its key comes from.
//!
//! Of the rules that hold for a use, the one with the most conditions decides, and of equals the
//! one that is worse. Where the CBOM does not say what a rule asks for (a key's size, a
//! purpose), the rule may hold. The verdict is then decided only where it is the same whether
//! the rule holds or not; elsewhere it is open, with each level it may be and what is missing.

mod diff;
mod facts;
mod migrate;
mod policy;
mod report;

pub use diff::Changes;
pub use facts::{Asset, At, Cbom, Holds, Use};
pub use migrate::Migration;
pub use policy::{Day, Level, Policy, Rule};
pub use report::{json, markdown, sarif};

use std::collections::BTreeSet;

/// What the policy says of one use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// One level, by a rule (or by none: the policy's default).
    Decided { level: u32, rule: Option<usize> },
    /// One of these, each with a rule that would give it, the worst first.
    Open {
        may: Vec<(u32, Option<usize>)>,
        missing: Vec<String>,
    },
}

/// The judgement of a CBOM.
pub struct Judged<'a> {
    pub policy: &'a Policy,
    pub day: Day,
    pub assets: Vec<(&'a Asset, Vec<(&'a Use, Verdict)>)>,
    /// The rules that are not in force on the day.
    pub not_in_force: Vec<usize>,
}

impl Policy {
    /// How bad a level is: by what it means for the whole, then by its own number.
    fn rank(&self, level: u32) -> (u32, u32) {
        (self.level(level).assessment_level, level)
    }

    /// One that says nothing of anything, to compare two CBOMs with no policy.
    pub fn none() -> Policy {
        Policy::parse(
            "id = \"none\"\nname = \"none\"\ndefault_assessment_level = 1\n\
             [[assessment_levels]]\nid = 1\nlabel = \"not judged\"\n\
             [[compliance_levels]]\nid = 1\nlabel = \"Not judged\"\n\
             description = \"No policy\"\nassessment_level = 1\n",
        )
        .expect("a policy with no rules")
    }

    fn judge(&self, asset: &Asset, u: &Use, rules: &[usize]) -> Verdict {
        // (`rules`: those in force, the ones that decide first)
        let (mut may, mut missing) = (Vec::new(), BTreeSet::new());
        let mut certain = false;
        for &i in rules {
            let rule = &self.rules[i];
            let (holds, open) = asset.matches(u, rule);
            if holds == Holds::No {
                continue;
            }
            may.push((rule.compliance_level, Some(i), open));
            if holds == Holds::Yes {
                certain = true;
                break;
            }
        }
        if !certain {
            may.push((self.default_assessment_level, None, Vec::new()));
        }
        let (last, by) = (may[may.len() - 1].0, may[may.len() - 1].1);
        if may.iter().all(|m| m.0 == last) {
            return Verdict::Decided {
                level: last,
                rule: by,
            };
        }
        // (a rule of the level it has anyway, behind all the others that may hold, leaves
        // nothing open)
        while may.len() > 1 && may[may.len() - 2].0 == last {
            may.remove(may.len() - 2);
        }
        missing.extend(may.iter().flat_map(|m| m.2.iter().cloned()));
        // (what else is not known of an algorithm that is not known goes without saying)
        if missing.contains(facts::ALGORITHM) {
            missing.retain(|m| !facts::OF_THE_ALGORITHM.contains(&m.as_str()));
        }
        let mut out: Vec<(u32, Option<usize>)> = Vec::new();
        for (level, rule, _) in may {
            if !out.iter().any(|(l, _)| *l == level) {
                out.push((level, rule));
            }
        }
        out.sort_by_key(|(l, _)| std::cmp::Reverse(self.rank(*l)));
        Verdict::Open {
            may: out,
            missing: missing.into_iter().collect(),
        }
    }

    pub fn evaluate<'a>(&'a self, cbom: &'a Cbom, day: Day) -> Judged<'a> {
        let (mut rules, not_in_force): (Vec<usize>, Vec<usize>) =
            (0..self.rules.len()).partition(|i| self.rules[*i].in_force(&day));
        rules.sort_by_key(|i| {
            let r = &self.rules[*i];
            std::cmp::Reverse((r.specificity(), self.rank(r.compliance_level)))
        });
        let judged = |a: &'a Asset| {
            let uses = a.uses.iter();
            (a, uses.map(|u| (u, self.judge(a, u, &rules))).collect())
        };
        Judged {
            policy: self,
            day,
            assets: cbom.assets.iter().map(judged).collect(),
            not_in_force,
        }
    }
}

impl Verdict {
    /// The worst it may be, and whether it is.
    pub fn worst(&self) -> (u32, bool) {
        match self {
            Verdict::Decided { level, .. } => (*level, true),
            Verdict::Open { may, .. } => (may[0].0, false),
        }
    }
}

impl Judged<'_> {
    /// The assessment of the whole: the worst of what is decided for the uses the program
    /// reaches, and the worst it may be with what is open, or only may be used.
    pub fn assessment(&self) -> (Option<u32>, Option<u32>) {
        let of = |decided: bool| {
            let uses = self.assets.iter().flat_map(|(_, u)| u);
            uses.filter(|(u, v)| u.reachable && (!decided || v.worst().1 && !u.possible))
                .map(|(_, v)| self.policy.level(v.worst().0).assessment_level)
                .max()
        };
        (of(true), of(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const LEVELS: &str = r#"
        id = "p"
        name = "P"
        default_assessment_level = 1
        [[assessment_levels]]
        id = 1
        label = "compliant"
        [[assessment_levels]]
        id = 2
        label = "not compliant"
        [[compliance_levels]]
        id = 1
        label = "Acceptable"
        description = "approved"
        assessment_level = 1
        [[compliance_levels]]
        id = 2
        label = "Disallowed"
        description = "not to be used"
        assessment_level = 2
    "#;

    fn verdicts(rules: &str, algorithm: serde_json::Value, contexts: &[&str]) -> Vec<Verdict> {
        let policy = Policy::parse(&format!("{LEVELS}{rules}")).unwrap();
        let occurrences: Vec<_> = contexts
            .iter()
            .map(|c| json!({ "location": "src/main.rs", "line": 1, "additionalContext": c }))
            .collect();
        let cbom = json!({ "bomFormat": "CycloneDX", "components": [ {
            "type": "cryptographic-asset",
            "name": algorithm["name"],
            "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": algorithm },
            "evidence": { "occurrences": occurrences },
        } ] });
        let cbom = Cbom::read(&cbom).unwrap();
        let judged = policy.evaluate(&cbom, "2026-12-22".parse().unwrap());
        judged.assets[0].1.iter().map(|(_, v)| v.clone()).collect()
    }

    /// The label the shipped migration policy gives a use on a day, or those it may have.
    fn migration(algorithm: serde_json::Value, context: &str, day: &str) -> Vec<String> {
        let policy = Policy::parse(include_str!("../../../policies/pqc-migration.toml")).unwrap();
        let cbom = json!({ "bomFormat": "CycloneDX", "components": [ {
            "type": "cryptographic-asset",
            "name": algorithm["name"],
            "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": algorithm },
            "evidence": { "occurrences": [
                { "location": "src/main.rs", "line": 1, "additionalContext": context }
            ] },
        } ] });
        let cbom = Cbom::read(&cbom).unwrap();
        let judged = policy.evaluate(&cbom, day.parse().unwrap());
        match &judged.assets[0].1[0].1 {
            Verdict::Decided { level, .. } => vec![policy.level(*level).label.clone()],
            Verdict::Open { may, .. } => may
                .iter()
                .map(|(l, _)| policy.level(*l).label.clone())
                .collect(),
        }
    }

    #[test]
    fn the_migration_policy_by_day_and_purpose() {
        let hash = |name: &str| json!({ "name": name, "primitive": "hash" });
        let says = |a: &serde_json::Value, purpose: &str, day: &str| {
            let context = format!("[reachable] [call] in main; use: digest; purpose: {purpose}");
            migration(a.clone(), &context, day)
        };
        let sha1 = hash("SHA-1");
        assert_eq!(says(&sha1, "security", "2030-12-31"), ["Deprecated"]);
        assert_eq!(says(&sha1, "security", "2031-01-01"), ["Disallowed"]);
        let not = "Not public-key cryptography";
        assert_eq!(says(&sha1, "non-security", "2031-01-01"), [not]);
        assert_eq!(
            says(&sha1, "undetermined", "2031-01-01"),
            ["Disallowed", not]
        );
        assert_eq!(says(&hash("SHA-256"), "undetermined", "2036-01-01"), [not]);
        assert_eq!(
            says(&hash("SHA-224"), "security", "2030-01-01"),
            ["To migrate"]
        );
        assert_eq!(
            says(&hash("SHA-224"), "security", "2031-01-01"),
            ["Disallowed"]
        );
        for (name, primitive) in [("HMAC-SHA-1", "mac"), ("PBKDF2-SHA-1-1000", "kdf")] {
            let a = json!({ "name": name, "primitive": primitive });
            assert_eq!(says(&a, "security", "2026-12-22"), ["Deprecated"], "{name}");
        }
        let kdf = json!({ "name": "PBKDF2-SHA-256", "primitive": "kdf" });
        assert_eq!(says(&kdf, "security", "2031-01-01"), [not]);
        let x25519 = json!({ "name": "x25519", "algorithmFamily": "ECDH", "primitive": "key-agree",
            "nistQuantumSecurityLevel": 0 });
        assert_eq!(
            says(&x25519, "security", "2026-12-22"),
            ["To migrate first"]
        );
        assert_eq!(says(&x25519, "security", "2031-01-01"), ["Deprecated"]);
        assert_eq!(says(&x25519, "security", "2036-01-01"), ["Disallowed"]);
        let kem = json!({ "name": "ML-KEM-768", "algorithmFamily": "ML-KEM", "primitive": "kem",
            "nistQuantumSecurityLevel": 3 });
        assert_eq!(says(&kem, "security", "2036-01-01"), ["Quantum-resistant"]);
    }

    fn decided(level: u32, rule: Option<usize>) -> Verdict {
        Verdict::Decided { level, rule }
    }

    const RSA: &str = r#"
        [[rule]]
        name = "rsa"
        compliance_level = 1
        description = "RSA"
        asset_type = "ALGORITHM"
        [[rule]]
        name = "rsa"
        parameter_set_identifier = "<2048"
        compliance_level = 2
        description = "RSA, short"
        asset_type = "ALGORITHM"
    "#;

    #[test]
    fn the_most_specific_rule_decides() {
        let rsa = |set: &str| {
            json!({ "name": "RSA-PKCS1-1.5", "algorithmFamily": "RSASSA-PKCS1",
                    "primitive": "signature", "parameterSetIdentifier": set })
        };
        let at = ["[reachable] [call] in main; use: sign"];
        assert_eq!(verdicts(RSA, rsa("1024"), &at), [decided(2, Some(1))]);
        assert_eq!(verdicts(RSA, rsa("4096"), &at), [decided(1, Some(0))]);
    }

    #[test]
    fn what_the_cbom_does_not_say_is_open() {
        let rsa = json!({ "name": "RSA-PKCS1-1.5", "algorithmFamily": "RSASSA-PKCS1",
                          "primitive": "signature" });
        let at = ["[reachable] [call] in main; use: sign"];
        let [Verdict::Open { may, missing }] = &verdicts(RSA, rsa, &at)[..] else {
            panic!("decided")
        };
        assert_eq!(may, &[(2, Some(1)), (1, Some(0))]);
        assert_eq!(missing, &["the parameter set or key size"]);
    }

    #[test]
    fn a_missing_fact_that_changes_nothing_leaves_it_decided() {
        let rules = RSA.replace("compliance_level = 1", "compliance_level = 2");
        let rsa = json!({ "name": "RSA-PSS", "algorithmFamily": "RSASSA-PSS",
                          "primitive": "signature" });
        let at = ["[reachable] [call] in main; use: sign"];
        assert_eq!(verdicts(&rules, rsa, &at), [decided(2, Some(0))]);
    }

    #[test]
    fn each_use_by_what_it_is_for() {
        let rules = r#"
            [[rule]]
            name = "md5"
            compliance_level = 2
            description = "MD5"
            asset_type = "ALGORITHM"
            [[rule]]
            name = "md5"
            purpose = "non-security"
            compliance_level = 1
            description = "MD5, not for security"
            asset_type = "ALGORITHM"
        "#;
        let md5 = json!({ "name": "MD5", "algorithmFamily": "MD5", "primitive": "hash" });
        let all = verdicts(
            rules,
            md5,
            &[
                "[reachable] [call] in a; use: digest; purpose: non-security; used: x",
                "[reachable] [call] in b; use: digest; purpose: security; used: x",
                "[reachable] [call] in c; use: digest; purpose: undetermined; because y",
                "[reachable] [component] in d; use: digest",
            ],
        );
        assert_eq!(all[..2], [decided(1, Some(1)), decided(2, Some(0))]);
        assert!(matches!(&all[2], Verdict::Open { missing, .. }
            if missing == &["whether it is there for security"]));
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn a_rule_in_its_time() {
        let rules = r#"
            [[rule]]
            name = "sha1"
            compliance_level = 1
            description = "until 2030"
            asset_type = "ALGORITHM"
            until = 2030-12-31
            [[rule]]
            name = "sha1"
            compliance_level = 2
            description = "after 2030"
            asset_type = "ALGORITHM"
            from = "2031-01-01"
        "#;
        let policy = Policy::parse(&format!("{LEVELS}{rules}")).unwrap();
        let cbom = json!({ "bomFormat": "CycloneDX", "components": [ {
            "type": "cryptographic-asset", "name": "SHA-1",
            "cryptoProperties": { "assetType": "algorithm" },
        } ] });
        let cbom = Cbom::read(&cbom).unwrap();
        for (day, level) in [("2030-12-31", 1), ("2031-01-01", 2)] {
            let judged = policy.evaluate(&cbom, day.parse().unwrap());
            assert_eq!(judged.assets[0].1[0].1.worst(), (level, true), "{day}");
        }
    }

    #[test]
    fn a_policy_that_says_what_cannot_be_is_refused() {
        for bad in [
            "purpose = \"secure\"",
            "primitve = \"hash\"",
            "from = 2031-01-01\nuntil = 2030-01-01",
            "parameter_set_identifier = \">=x\"",
        ] {
            let rule = format!(
                "[[rule]]\ncompliance_level = 1\ndescription = \"d\"\nasset_type = \"algorithm\"\n{bad}"
            );
            assert!(Policy::parse(&format!("{LEVELS}{rule}")).is_err(), "{bad}");
        }
    }
}
