//! A policy file: the TOML format of the FBK fork of CBOMkit (Foroncelli et al., SSR 2025), with
//! what a CBOM of this tool has to match on beyond it.

use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub id: String,
    pub name: String,
    /// The compliance level of what no rule is about. (The format calls it an assessment level,
    /// and its own evaluator looks it up among the compliance levels.)
    pub default_assessment_level: u32,
    /// What the rules are taken from.
    #[serde(default)]
    pub source: Option<String>,
    pub assessment_levels: Vec<Assessment>,
    pub compliance_levels: Vec<Level>,
    #[serde(default, rename = "rule")]
    pub rules: Vec<Rule>,
}

/// How bad it is for the whole: the higher the id, the worse.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub id: u32,
    pub label: String,
}

/// What is said of one asset.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Level {
    pub id: u32,
    pub label: String,
    pub description: String,
    pub assessment_level: u32,
    /// (How CBOMkit shows it.)
    #[serde(default, rename = "color")]
    _color: Option<String>,
    #[serde(default, rename = "icon")]
    _icon: Option<String>,
}

/// One value, or any of several.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Any {
    One(String),
    Of(Vec<String>),
}

impl Any {
    pub fn values(&self) -> &[String] {
        match self {
            Any::One(v) => std::slice::from_ref(v),
            Any::Of(v) => v,
        }
    }
}

/// A number, or a range of them (`>=112 <128`).
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum NumberRaw {
    Number(i64),
    Text(String),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "NumberRaw")]
pub enum Number {
    Range(Vec<(Cmp, f64)>),
    /// Not a number: compared as it is.
    Text(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmp {
    Lt,
    Le,
    Eq,
    Ge,
    Gt,
}

impl TryFrom<NumberRaw> for Number {
    type Error = String;

    fn try_from(raw: NumberRaw) -> Result<Self, String> {
        let text = match raw {
            NumberRaw::Number(n) => return Ok(Number::Range(vec![(Cmp::Eq, n as f64)])),
            NumberRaw::Text(t) => t,
        };
        if !text.contains(['<', '>', '=']) {
            return Ok(match text.trim().parse() {
                Ok(n) => Number::Range(vec![(Cmp::Eq, n)]),
                Err(_) => Number::Text(text),
            });
        }
        let part = regex::Regex::new(r"^\s*(<=|>=|<|>|=)?\s*(\d+(?:\.\d+)?)").unwrap();
        let (mut out, mut rest) = (Vec::new(), text.trim());
        while !rest.is_empty() {
            let m = part
                .captures(rest)
                .ok_or_else(|| format!("`{text}` is not a range of numbers"))?;
            let cmp = match m.get(1).map(|m| m.as_str()) {
                Some("<=") => Cmp::Le,
                Some(">=") => Cmp::Ge,
                Some("<") => Cmp::Lt,
                Some(">") => Cmp::Gt,
                _ => Cmp::Eq,
            };
            out.push((
                cmp,
                m[2].parse().map_err(|_| format!("`{text}`: a number"))?,
            ));
            rest = rest[m[0].len()..].trim_start();
        }
        Ok(Number::Range(out))
    }
}

impl Number {
    /// Does a value satisfy it? None where the value has no number to compare.
    pub fn holds(&self, value: &str) -> Option<bool> {
        match self {
            Number::Text(t) => Some(plain(t) == plain(value)),
            Number::Range(parts) => {
                let digits = value.trim_start_matches(|c: char| !c.is_ascii_digit());
                let end = digits
                    .find(|c: char| !c.is_ascii_digit() && c != '.')
                    .unwrap_or(digits.len());
                let n: f64 = digits[..end].trim_end_matches('.').parse().ok()?;
                Some(parts.iter().all(|(cmp, x)| match cmp {
                    Cmp::Lt => n < *x,
                    Cmp::Le => n <= *x,
                    Cmp::Eq => n == *x,
                    Cmp::Ge => n >= *x,
                    Cmp::Gt => n > *x,
                }))
            }
        }
    }
}

/// A name as it is compared: letters and digits, without case (`SHA-256` is `sha256`).
pub fn plain(s: &str) -> String {
    let kept = s.chars().filter(|c| c.is_ascii_alphanumeric());
    kept.map(|c| c.to_ascii_lowercase()).collect()
}

/// Conditions that must all hold, and the level of what they hold for.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub description: String,
    pub compliance_level: u32,
    pub asset_type: String,
    /// The asset's name, or its algorithm's family with or without the parameter set (`aes`,
    /// `AES128`). With a `*` for any text it is compared as it is written, but for case
    /// (`*-SHA-1`).
    pub name: Option<Any>,
    pub oid: Option<String>,
    pub primitive: Option<Any>,
    pub mode: Option<Any>,
    pub padding: Option<Any>,
    pub parameter_set_identifier: Option<Number>,
    pub curve: Option<Any>,
    pub execution_environment: Option<Any>,
    pub implementation_platform: Option<Any>,
    pub certification_level: Option<Any>,
    /// What the use does (`ENCRYPT`), any of these.
    pub crypto_functions: Option<Any>,
    pub classical_security_level: Option<Number>,
    pub nist_quantum_security_level: Option<Number>,
    /// Of key material: its size in bits, its kind (`private-key`).
    pub size: Option<Number>,
    #[serde(rename = "type")]
    pub kind: Option<Any>,
    /// Of a protocol: a version it may negotiate.
    pub version: Option<Any>,
    pub subject_name: Option<String>,
    pub issuer_name: Option<String>,

    // --- What this tool adds
    /// `vulnerable`: broken by a quantum computer (Shor's algorithm).
    pub quantum: Option<Any>,
    /// Is the use there for security (Layer 3): `security` or `non-security`?
    pub purpose: Option<Any>,
    /// `reachable` from the program's entry points, or only `present` in it.
    pub reachability: Option<Any>,
    /// Where an argument comes from, by its role: `{ nonce = "hard-coded" }`.
    #[serde(default)]
    pub provenance: std::collections::BTreeMap<String, Any>,
    /// Is a key exchange half of a hybrid, its secret only used together with that of a
    /// post-quantum KEM: `yes` or `in part`?
    pub hybrid: Option<Any>,
    /// The state of a known vulnerability of the asset (Layer 4): `exploitable`.
    pub advisory: Option<Any>,
    /// The first and the last day the rule is in force.
    pub from: Option<Day>,
    pub until: Option<Day>,
}

/// A day, as `2030-12-31` is written: a TOML date or a string.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "toml::Value")]
pub struct Day(String);

impl TryFrom<toml::Value> for Day {
    type Error = String;

    fn try_from(v: toml::Value) -> Result<Self, String> {
        match v {
            toml::Value::Datetime(d) => d.to_string().parse(),
            toml::Value::String(s) => s.parse(),
            v => Err(format!("`{v}` is not a day")),
        }
    }
}

impl std::str::FromStr for Day {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("`{s}` is not a day (write it as 2030-12-31)");
        let parts: Vec<&str> = s.split('-').collect();
        let digits = |p: &str, n: usize| p.len() == n && p.bytes().all(|b| b.is_ascii_digit());
        let [y, m, d] = parts[..] else {
            return Err(bad());
        };
        if !digits(y, 4) || !digits(m, 2) || !digits(d, 2) {
            return Err(bad());
        }
        let leap = |y: u32| y.is_multiple_of(4) && !y.is_multiple_of(100) || y.is_multiple_of(400);
        let last = match m.parse().unwrap() {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => 28 + u32::from(leap(y.parse().unwrap())),
            _ => return Err(bad()),
        };
        if !(1..=last).contains(&d.parse().unwrap()) {
            return Err(bad());
        }
        Ok(Day(s.to_string()))
    }
}

impl std::fmt::Display for Day {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Day {
    /// The day it is, in UTC.
    pub fn today() -> Day {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        Day::since_epoch(now.map_or(0, |d| d.as_secs() / 86_400))
    }

    fn since_epoch(days: u64) -> Day {
        // (years counted from March, so that a leap day is the last of one: 400 of them are
        // 146,097 days)
        let z = days + 719_468;
        let (era, doe) = (z / 146_097, z % 146_097);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let (d, m) = (
            doy - (153 * mp + 2) / 5 + 1,
            if mp < 10 { mp + 3 } else { mp - 9 },
        );
        let y = yoe + era * 400 + u64::from(m <= 2);
        Day(format!("{y:04}-{m:02}-{d:02}"))
    }
}

impl Rule {
    /// How many conditions it has: of the rules that hold, the one with most of them decides.
    pub fn specificity(&self) -> usize {
        let any = [
            &self.name,
            &self.primitive,
            &self.mode,
            &self.padding,
            &self.curve,
            &self.execution_environment,
            &self.implementation_platform,
            &self.certification_level,
            &self.crypto_functions,
            &self.kind,
            &self.version,
            &self.quantum,
            &self.purpose,
            &self.reachability,
            &self.hybrid,
            &self.advisory,
        ];
        let numbers = [
            &self.parameter_set_identifier,
            &self.classical_security_level,
            &self.nist_quantum_security_level,
            &self.size,
        ];
        let texts = [&self.oid, &self.subject_name, &self.issuer_name];
        any.iter().filter(|c| c.is_some()).count()
            + numbers.iter().filter(|c| c.is_some()).count()
            + texts.iter().filter(|c| c.is_some()).count()
            + self.provenance.len()
        // (`from` and `until` say when the rule is one, not what it is about)
    }

    pub fn in_force(&self, day: &Day) -> bool {
        self.from.as_ref().is_none_or(|d| d <= day) && self.until.as_ref().is_none_or(|d| day <= d)
    }
}

/// The values a condition may ask for, where a CBOM can only have these: any other would never
/// hold, and the rule silently say nothing.
const WORDS: &[(&str, &[&str])] = &[
    (
        "asset_type",
        &[
            "algorithm",
            "certificate",
            "protocol",
            "related-crypto-material",
        ],
    ),
    (
        "primitive",
        &[
            "drbg",
            "mac",
            "block-cipher",
            "stream-cipher",
            "signature",
            "hash",
            "pke",
            "xof",
            "kdf",
            "key-agree",
            "kem",
            "ae",
            "combiner",
            "key-wrap",
            "other",
            "unknown",
        ],
    ),
    (
        "crypto_functions",
        &[
            "generate",
            "keygen",
            "encrypt",
            "decrypt",
            "digest",
            "tag",
            "keyderive",
            "sign",
            "verify",
            "encapsulate",
            "decapsulate",
            "other",
            "unknown",
        ],
    ),
    (
        "provenance",
        &[
            "hard-coded",
            "partly hard-coded",
            // (of a value that is not given)
            "absent",
            "rng",
            "seed",
            "file",
            "environment",
            "derived",
            // (what a function gave, whatever it was given)
            "computed",
            // (what the callers give, which are not in the CBOM)
            "parameter",
        ],
    ),
    ("quantum", &["vulnerable"]),
    ("purpose", &["security", "non-security"]),
    ("reachability", &["reachable", "present"]),
    ("hybrid", &["yes", "in part"]),
    (
        "advisory",
        &[
            "exploitable",
            "in_triage",
            "not_affected",
            "resolved",
            "resolved_with_pedigree",
            "false_positive",
        ],
    ),
];

impl Policy {
    pub fn parse(text: &str) -> Result<Policy> {
        let p: Policy = toml::from_str(text).context("reading the policy")?;
        for l in &p.compliance_levels {
            if !p
                .assessment_levels
                .iter()
                .any(|a| a.id == l.assessment_level)
            {
                bail!(
                    "compliance level {} is of assessment level {}, which there is not",
                    l.id,
                    l.assessment_level
                );
            }
        }
        let level = |id: u32| p.compliance_levels.iter().any(|l| l.id == id);
        if !level(p.default_assessment_level) {
            bail!(
                "the default is compliance level {}, which there is not",
                p.default_assessment_level
            );
        }
        for (i, r) in p.rules.iter().enumerate() {
            let which = || format!("rule {} (`{}`)", i + 1, r.description);
            if !level(r.compliance_level) {
                bail!(
                    "{}: compliance level {}, which there is not",
                    which(),
                    r.compliance_level
                );
            }
            let kind = Some(Any::One(r.asset_type.clone()));
            let origins = r.provenance.values().cloned().map(Some);
            let origins: Vec<_> = origins.collect();
            let words = [
                ("asset_type", &kind),
                ("primitive", &r.primitive),
                ("crypto_functions", &r.crypto_functions),
                ("quantum", &r.quantum),
                ("purpose", &r.purpose),
                ("reachability", &r.reachability),
                ("hybrid", &r.hybrid),
                ("advisory", &r.advisory),
            ];
            for (field, given) in words
                .into_iter()
                .chain(origins.iter().map(|o| ("provenance", o)))
            {
                let known = WORDS.iter().find(|(f, _)| *f == field).unwrap().1;
                for v in given.iter().flat_map(Any::values) {
                    if !known.iter().any(|k| plain(k) == plain(v)) {
                        bail!("{}: `{v}` is no value of {field}", which());
                    }
                }
            }
            if let (Some(from), Some(until)) = (&r.from, &r.until)
                && from > until
            {
                bail!("{}: in force from {from} until {until}", which());
            }
        }
        Ok(p)
    }

    pub fn level(&self, id: u32) -> &Level {
        let found = self.compliance_levels.iter().find(|l| l.id == id);
        found.expect("checked when the policy was read")
    }

    pub fn assessment(&self, id: u32) -> &Assessment {
        let found = self.assessment_levels.iter().find(|a| a.id == id);
        found.expect("checked when the policy was read")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(s: &str) -> Number {
        NumberRaw::Text(s.into()).try_into().unwrap()
    }

    #[test]
    fn ranges() {
        for (r, v, holds) in [
            (">=112 <128", "112", Some(true)),
            (">=112 <128", "128", Some(false)),
            (">= 128", "256", Some(true)),
            ("= 128", "128", Some(true)),
            ("<112", "P-256", Some(false)),
            (">=128", "secp256k1", Some(true)),
            (">=128", "Curve", None),
            ("ML-KEM-768", "mlkem768", Some(true)),
        ] {
            assert_eq!(range(r).holds(v), holds, "{r} {v}");
        }
        assert!(Number::try_from(NumberRaw::Text(">=a".into())).is_err());
    }

    #[test]
    fn days() {
        for (n, d) in [
            (0, "1970-01-01"),
            (11_016, "2000-02-29"),
            (11_017, "2000-03-01"),
            (20_809, "2026-12-22"),
        ] {
            assert_eq!(Day::since_epoch(n).to_string(), d);
        }
        assert!("2030-02-29".parse::<Day>().is_err());
        assert!("2030-13-01".parse::<Day>().is_err());
        assert!("2028-02-29".parse::<Day>().is_ok());
    }
}
