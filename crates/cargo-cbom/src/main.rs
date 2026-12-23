//! `cargo cbom`: CycloneDX 1.7 CBOM for a Cargo workspace (Layers 1 and 2).
//!
//!   cargo cbom [--manifest-path P] [--features F] [-o cbom.json]
//!   cargo cbom verify cbom.json [--manifest-path P] [--self-test]

mod validate;
mod verify;
mod walkcheck;

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use rcbom_analysis::{RunInfo, analyze, load_facts, to_cyclonedx};
use rcbom_kb::{Kb, Role};

/// The nightly the driver is built with; it must compile the analysed project too.
const TOOLCHAIN: &str = "nightly-2026-09-25";

/// The pinned toolchain's sysroot.
pub(crate) fn sysroot() -> Result<String> {
    let out = Command::new("rustc")
        .arg(format!("+{TOOLCHAIN}"))
        .args(["--print", "sysroot"])
        .output()?;
    if !out.status.success() {
        bail!(
            "toolchain {TOOLCHAIN} missing: rustup toolchain install {TOOLCHAIN} --component rustc-dev,llvm-tools,rust-src"
        );
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}

#[derive(Parser)]
#[command(
    bin_name = "cargo cbom",
    version,
    about = "Generate a CycloneDX 1.7 CBOM for a Cargo workspace"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    args: GenArgs,
}

#[derive(clap::Args)]
struct GenArgs {
    #[arg(long, default_value = "Cargo.toml")]
    manifest_path: PathBuf,
    /// Features to enable, as with cargo.
    #[arg(long, value_delimiter = ',')]
    features: Vec<String>,
    /// Enable every feature of the selected packages, as with cargo.
    #[arg(long)]
    all_features: bool,
    /// Do not enable the `default` feature, as with cargo.
    #[arg(long)]
    no_default_features: bool,
    /// Only these workspace members and what they depend on, as with cargo (default: the whole
    /// workspace).
    #[arg(short, long, value_name = "MEMBER")]
    package: Vec<String>,
    /// The platform the artifact is built for, as with cargo (default: the host). The pinned
    /// toolchain needs its standard library (`rustup target add`), and `--check-walk` a linker
    /// for it.
    #[arg(long, value_name = "TRIPLE")]
    target: Option<String>,
    /// Output file (default: stdout).
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// The rcbom-driver binary (default: $RCBOM_DRIVER, then next to this executable).
    #[arg(long)]
    driver: Option<PathBuf>,
    /// Layer 1 only: no compilation, nothing from the project is executed by rcbom.
    #[arg(long)]
    manifest_only: bool,
    /// The cargo profile whose code is analysed. The default is what ships: `release`, where
    /// `cfg(debug_assertions)` code is not compiled.
    #[arg(long, default_value = "release")]
    profile: String,
    /// Also link each binary unoptimised and count the code the linker keeps that the walk from
    /// its entry points did not reach, by class (`rcbom:run:walk-check`; gaps on stderr).
    #[arg(long)]
    check_walk: bool,
    /// Write every call the walked code makes into a crypto package to this file, one per line
    /// with how the boundary check accounts for it: position, `cited` or the reason it needs no
    /// occurrence (or `not cited`), callee, its trait, the calling function, on whose behalf.
    #[arg(long)]
    boundary_list: Option<PathBuf>,
    /// Also report the known vulnerabilities of the build's packages, and whether its code
    /// reaches what they name (`vulnerabilities`): the directory of a RustSec advisory database
    /// (a clone of https://github.com/rustsec/advisory-db; without a value, the one `cargo audit`
    /// keeps, `$CARGO_HOME/advisory-db`). Nothing is fetched.
    #[arg(long, value_name = "DIR", num_args = 0..=1, default_missing_value = "")]
    advisories: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check every evidence position in a CBOM against the source it cites.
    Verify {
        cbom: PathBuf,
        #[arg(long, default_value = "Cargo.toml")]
        manifest_path: PathBuf,
        /// Also shift every verified position by one line or column and count how many shifted
        /// positions the check rejects (each accepted one is printed).
        #[arg(long)]
        self_test: bool,
    },
    /// Judge the uses of cryptography in a CBOM by a policy (Layer 5). Any CycloneDX CBOM can
    /// be judged; one of this tool's says more of each use.
    Check {
        cbom: PathBuf,
        /// The policy: TOML, in the format of the FBK fork of CBOMkit.
        #[arg(long, value_name = "FILE")]
        policy: PathBuf,
        /// The day to judge as of, for rules that hold from or until one (default: today).
        #[arg(long, value_name = "YYYY-MM-DD")]
        date: Option<rcbom_policy::Day>,
        #[arg(long, value_enum, default_value = "markdown")]
        format: Format,
        /// Output file (default: stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// When to exit with an error: where a use the program reaches is at the policy's worst
        /// assessment level (`decided`), where it may be, for all the CBOM says (`open`), or
        /// never.
        #[arg(long, value_enum, default_value = "decided")]
        fail_on: FailOn,
    },
    /// What is left to do for each use of public-key cryptography that a quantum computer breaks:
    /// change the program's code, configure or update a dependency, or nothing.
    Migrate {
        cbom: PathBuf,
        /// JSON and not Markdown.
        #[arg(long)]
        json: bool,
        /// Output file (default: stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// What changed in the uses of cryptography from one CBOM to another (a pull request's base
    /// and head), wherever the lines moved.
    Diff {
        old: PathBuf,
        new: PathBuf,
        /// Judge what is new or changed by this policy, and exit with an error where it is at the
        /// policy's worst assessment level.
        #[arg(long, value_name = "FILE")]
        policy: Option<PathBuf>,
        /// The day to judge as of (default: today).
        #[arg(long, value_name = "YYYY-MM-DD")]
        date: Option<rcbom_policy::Day>,
        /// JSON and not Markdown.
        #[arg(long)]
        json: bool,
        /// Output file (default: stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Format {
    Markdown,
    Json,
    Sarif,
}

#[derive(Clone, Copy, PartialEq, clap::ValueEnum)]
enum FailOn {
    Decided,
    Open,
    Never,
}

fn main() -> Result<()> {
    // the walk check's own build runs us in the compiler's place
    if std::env::var_os(walkcheck::AS_RUSTC).is_some() {
        walkcheck::rustc(std::env::args().skip(1).collect());
    }
    // `cargo cbom ...` runs us as `cargo-cbom cbom ...`
    let mut args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "cbom") {
        args.remove(1);
    }
    let cli = Cli::parse_from(args);
    match cli.cmd {
        Some(Cmd::Verify {
            cbom,
            manifest_path,
            self_test,
        }) => verify::run(&cbom, &manifest_path, self_test),
        Some(Cmd::Check {
            cbom,
            policy,
            date,
            format,
            output,
            fail_on,
        }) => check(&cbom, &policy, date, format, output.as_deref(), fail_on),
        Some(Cmd::Migrate { cbom, json, output }) => {
            let (bom, kb) = (read_cbom(&cbom)?, Kb::seed()?);
            let of = rcbom_policy::Migration::of(&bom, &kb);
            let text = if json {
                serde_json::to_string_pretty(&of.json())? + "\n"
            } else {
                of.markdown()
            };
            write(output.as_deref(), &text)
        }
        Some(Cmd::Diff {
            old,
            new,
            policy,
            date,
            json,
            output,
        }) => diff(&old, &new, policy.as_deref(), date, json, output.as_deref()),
        None => generate(&cli.args),
    }
}

fn read(p: &std::path::Path) -> Result<String> {
    std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))
}

fn write(output: Option<&std::path::Path>, text: &str) -> Result<()> {
    match output {
        Some(p) => std::fs::write(p, text).with_context(|| format!("writing {}", p.display())),
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

fn read_cbom(p: &std::path::Path) -> Result<rcbom_policy::Cbom> {
    let bom = serde_json::from_str(&read(p)?);
    rcbom_policy::Cbom::read(&bom.with_context(|| format!("reading {}", p.display()))?)
}

fn diff(
    old: &std::path::Path,
    new: &std::path::Path,
    policy: Option<&std::path::Path>,
    date: Option<rcbom_policy::Day>,
    json: bool,
    output: Option<&std::path::Path>,
) -> Result<()> {
    use rcbom_policy::{Changes, Day, Policy};
    let given = policy.map(|p| Policy::parse(&read(p)?)).transpose()?;
    let policy = given.clone().unwrap_or_else(Policy::none);
    let (old, new) = (read_cbom(old)?, read_cbom(new)?);
    let judged = policy.evaluate(&new, date.unwrap_or_else(Day::today));
    let changes = Changes::of(&old, &judged);
    let by = given.is_some().then_some(&judged);
    let text = if json {
        serde_json::to_string_pretty(&changes.json(by))? + "\n"
    } else {
        changes.markdown(by)
    };
    write(output, &text)?;
    let worst = policy.assessment_levels.iter().map(|a| a.id).max();
    if given.is_some() && changes.judged(&judged).assessment().0 == worst {
        let label = &policy.assessment(worst.unwrap_or(0)).label;
        bail!("by the policy `{}` what is new is {label}", policy.id);
    }
    Ok(())
}

/// Layer 5: the CBOM alone is read, not the project.
fn check(
    cbom: &std::path::Path,
    policy: &std::path::Path,
    date: Option<rcbom_policy::Day>,
    format: Format,
    output: Option<&std::path::Path>,
    fail_on: FailOn,
) -> Result<()> {
    use rcbom_policy::{Day, Policy, json, markdown, sarif};
    let policy = Policy::parse(&read(policy)?)?;
    let bom = read_cbom(cbom)?;
    let judged = policy.evaluate(&bom, date.unwrap_or_else(Day::today));
    let text = match format {
        Format::Markdown => markdown(&judged),
        Format::Json => serde_json::to_string_pretty(&json(&judged))? + "\n",
        Format::Sarif => serde_json::to_string_pretty(&sarif(&judged))? + "\n",
    };
    write(output, &text)?;
    let worst = policy.assessment_levels.iter().map(|a| a.id).max();
    let (decided, at_worst) = judged.assessment();
    let of = match fail_on {
        FailOn::Decided => decided,
        FailOn::Open => at_worst,
        FailOn::Never => None,
    };
    if of.is_some() && of == worst {
        let label = &policy.assessment(worst.unwrap_or(0)).label;
        let may = if decided == worst { "" } else { "at worst " };
        bail!("by the policy `{}` the CBOM is {may}{label}", policy.id);
    }
    Ok(())
}

impl GenArgs {
    /// What the run builds: cargo's selection flags as given, for the host without `--target`.
    fn selection(&self) -> Result<rcbom_manifest::Selection> {
        Ok(rcbom_manifest::Selection {
            target: match &self.target {
                Some(t) => t.clone(),
                None => rcbom_manifest::host_triple()?,
            },
            cross: self.target.is_some(),
            features: self.features.clone(),
            all_features: self.all_features,
            no_default_features: self.no_default_features,
            packages: self.package.clone(),
        })
    }
}

fn generate(a: &GenArgs) -> Result<()> {
    let kb = Kb::seed()?;
    // (one toolchain for the whole run: Layer 1 reads what the build of Layer 2 is made of)
    if !a.manifest_only {
        rcbom_manifest::use_toolchain(TOOLCHAIN);
    }
    let sel = a.selection()?;
    eprintln!("cbom: layer 1 (cargo metadata)");
    let man = rcbom_manifest::load(&a.manifest_path, &sel, &kb)?;

    // Layer 4: the advisories that match, before the walks, which are asked of the functions
    // they name
    let db = match &a.advisories {
        Some(d) if d.as_os_str().is_empty() => Some(cargo_home()?.join("advisory-db")),
        d => d.clone(),
    }
    .map(|d| rcbom_vuln::Db::open(&d))
    .transpose()?;
    let matched = db
        .as_ref()
        .map(|db| db.matched(&kb, &man, &sel.target))
        .transpose()?;
    let questions = matched.as_ref().map(rcbom_vuln::Matched::questions);

    let dir = man.target_directory.join("rcbom");
    // (the walk check builds the binaries once more, unoptimised, before the facts are read:
    // the two are not held at once. Where that build fails, for want of memory or at the
    // link, the analysis is done all the same: the CBOM is written without the check, says so,
    // and the run fails after it)
    let mut bins = None;
    let mut facts = if a.manifest_only {
        Vec::new()
    } else {
        let facts_dir = dir.join("facts");
        let units = run_driver(
            a,
            &sel,
            &man,
            &dir,
            &facts_dir,
            &kb,
            questions.as_deref().unwrap_or_default(),
        )?;
        if a.check_walk && rcbom_analysis::walked_binary(&facts_dir, &units)? {
            bins = Some(walkcheck::binaries(a, &sel, &dir).map_err(|e| format!("{e:#}")));
        }
        load_facts(&facts_dir, &units)?
    };
    eprintln!("cbom: layer 2 analysis ({} crates)", facts.len());
    let mut an = analyze(&kb, &man, &mut facts);
    an.layer2 = !a.manifest_only;
    if an.layer2 {
        an.notes.extend(unbuilt(&sel, &man, &an.artifacts));
    }
    let (walk_check, walk_failed) = match bins {
        Some(Ok(bins)) => match walkcheck::run(&sel, &man, &facts, &bins) {
            Ok(r) => (r, None),
            Err(e) => (Vec::new(), Some(format!("{e:#}"))),
        },
        Some(Err(e)) => (Vec::new(), Some(e)),
        None => (Vec::new(), None),
    };
    let advisories = matched.map(|m| m.verdicts(&man, &facts, &an));
    drop(facts);
    let run = RunInfo {
        tool_version: env!("CARGO_PKG_VERSION").into(),
        toolchain: if a.manifest_only {
            "none".into()
        } else {
            TOOLCHAIN.into()
        },
        selection: sel,
        profile: if a.manifest_only {
            "none".into()
        } else {
            a.profile.clone()
        },
        packages: man.packages.len(),
        sandbox: "none (draft: run only on trusted code)".into(),
        walk_check: walk_check
            .iter()
            .map(walkcheck::Report::summary)
            .chain(walk_failed.iter().map(|e| format!("not run: {e}")))
            .collect(),
    };
    let bom = to_cyclonedx(&kb, &man, &an, &run, advisories.as_ref());
    let errors = validate::validate(&bom)?;
    if !errors.is_empty() {
        for e in &errors {
            eprintln!("cbom: schema: {e}");
        }
        bail!(
            "the CBOM does not validate against CycloneDX 1.7 ({} errors)",
            errors.len()
        );
    }
    let text = serde_json::to_string_pretty(&bom)? + "\n";
    match &a.output {
        Some(p) => std::fs::write(p, text)?,
        None => print!("{text}"),
    }
    summary(&kb, &an);
    if let Some(v) = &advisories {
        eprintln!("cbom: advisories: {}", v.summary);
        for e in &v.entries {
            eprintln!(
                "  {:<18} {:<30} {:<12} {}",
                e["id"].as_str().unwrap_or_default(),
                e["affects"][0]["ref"]
                    .as_str()
                    .and_then(|r| r.strip_prefix("pkg:cargo/"))
                    .unwrap_or_default(),
                e["analysis"]["state"].as_str().unwrap_or_default(),
                e["analysis"]["detail"].as_str().unwrap_or_default(),
            );
        }
        for n in &v.notes {
            eprintln!("cbom: note: {n}");
        }
    }
    walkcheck::print(&walk_check);
    if an.layer2 {
        // (a call into a crypto package the CBOM cites nowhere, for no reason it states)
        eprintln!("cbom: boundary check: {}", an.coverage.summary());
        for (loc, line, col, callee, owner) in &an.coverage.uncited {
            eprintln!(
                "  not cited: {loc}:{line}:{col} {} (in {})",
                an.written(callee),
                an.written(owner)
            );
        }
    }
    if let Some(p) = &a.boundary_list {
        // (a crate two packages share a name for: said with its package, `Analysis::written`)
        let lines: String = an
            .coverage
            .calls
            .iter()
            .map(|c| c.line(|s| an.written(s)) + "\n")
            .collect();
        std::fs::write(p, lines)?;
    }
    if let Some(e) = walk_failed {
        bail!("the walk check was not run ({e}): the CBOM is written without it");
    }
    Ok(())
}

fn summary(kb: &rcbom_kb::Kb, an: &rcbom_analysis::Analysis) {
    eprintln!("cbom: {} assets (valid CycloneDX 1.7)", an.assets.len());
    for a in an.assets.values() {
        eprintln!(
            "  {:<24} {:<9} {:>3} occurrences  {}",
            a.name,
            if a.reachable() {
                "reachable"
            } else {
                "present"
            },
            a.occurrences.len(),
            a.observed_functions()
                .into_iter()
                .collect::<Vec<_>>()
                .join(",")
        );
    }
    // where a move to post-quantum cryptography starts: the algorithms that meet none of
    // NIST's security categories (`[[quantum]]`: broken by a quantum computer, or a hash
    // whose collision category is below 1), those that can run first
    let mut none: Vec<(bool, &str)> = an
        .assets
        .values()
        .filter(|a| a.algo.material.is_none())
        .filter(|a| {
            kb.quantum_category(&a.algo.family, &a.name)
                .is_some_and(|q| q.category == 0)
        })
        .map(|a| (!a.reachable(), a.name.as_str()))
        .collect();
    none.sort();
    none.dedup();
    if !none.is_empty() {
        eprintln!(
            "cbom: NIST quantum security level 0 (no category met): {}",
            none.iter()
                .map(|(present, n)| if *present {
                    format!("{n} (present)")
                } else {
                    n.to_string()
                })
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    for n in &an.notes {
        eprintln!("cbom: note: {}", rcbom_facts::real(n));
    }
}

/// Where cargo keeps what it downloads.
fn cargo_home() -> Result<PathBuf> {
    match std::env::var_os("CARGO_HOME") {
        Some(d) => Ok(PathBuf::from(d)),
        None => std::env::home_dir()
            .map(|h| h.join(".cargo"))
            .context("no home directory: give --advisories its value"),
    }
}

fn find_driver(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let exe = std::env::current_exe()?;
    let mut candidates = vec![exe.with_file_name("rcbom-driver")];
    if let Some(p) = std::env::var_os("RCBOM_DRIVER") {
        candidates.insert(0, PathBuf::from(p));
    }
    // development layout: the driver is its own cargo project
    let dev = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rcbom-driver/target");
    candidates.push(dev.join("release/rcbom-driver"));
    candidates.push(dev.join("debug/rcbom-driver"));
    candidates.into_iter().find(|p| p.exists()).context(
        "rcbom-driver not found: build it (cd crates/rcbom-driver && cargo build) or pass --driver",
    )
}

/// Runs the build with the driver; returns the units (`<crate><extra-filename>`) the build
/// consists of, fresh or rebuilt, as cargo reports them.
/// What the manifest declares and the build analysed does not hold: each binary of a selected
/// member that no walk is of, with the features it is built only with, and that nothing at
/// all was walked. cargo leaves a binary out without a word where a feature it requires is not
/// enabled (qsv 16.1.0 declares three, each behind a feature: with none, nothing is compiled),
/// and a CBOM of that build describes none of its code: the run says so.
fn unbuilt(
    sel: &rcbom_manifest::Selection,
    man: &rcbom_manifest::Manifest,
    artifacts: &[String],
) -> Vec<String> {
    let walked: Vec<String> = artifacts
        .iter()
        .filter_map(|a| a.strip_prefix("bin "))
        .map(|n| n.replace('-', "_"))
        .collect();
    let mut notes = Vec::new();
    for p in man
        .packages
        .iter()
        .filter(|p| p.member && (sel.packages.is_empty() || sel.packages.contains(&p.name)))
    {
        for (bin, requires) in &p.bin_requires {
            if walked.contains(&bin.replace('-', "_")) {
                continue;
            }
            let why = match requires.as_slice() {
                [] => String::new(),
                [one] => format!(", which its manifest builds only with the feature `{one}`"),
                more => format!(
                    ", which its manifest builds only with the features `{}`",
                    more.join("`, `")
                ),
            };
            notes.push(format!(
                "the binary {bin} of {} is not in the build analysed{why}: none of its code is \
                 described",
                p.name
            ));
        }
    }
    if artifacts.is_empty() {
        notes.push(
            "the build analysed holds no binary and no library of the workspace: the CBOM \
             describes what the manifest declares, and no code"
                .into(),
        );
    }
    notes
}

fn run_driver(
    a: &GenArgs,
    sel: &rcbom_manifest::Selection,
    man: &rcbom_manifest::Manifest,
    dir: &Path,
    facts_dir: &Path,
    kb: &rcbom_kb::Kb,
    questions: &str,
) -> Result<std::collections::BTreeSet<String>> {
    let semantics = kb.driver_semantics();
    // the program's own packages: their crates are never knowledge-base or stop crates, even
    // when named like one
    let mut local_dirs: Vec<String> = man
        .packages
        .iter()
        .filter(|p| p.local)
        .map(|p| p.manifest_dir.display().to_string())
        .collect();
    local_dirs.sort();
    let driver = find_driver(a.driver.as_deref())?;
    let sysroot = sysroot()?;
    let compiler = Command::new("rustc")
        .arg(format!("+{TOOLCHAIN}"))
        .arg("-vV")
        .output()?;
    let compiler = String::from_utf8_lossy(&compiler.stdout).to_string();
    // the crates of the build's packages, by their library names (the package md-5's library
    // is `md5`), each with its package's source directory: two packages may name their library
    // alike (md5 0.7 and md-5), and the driver tells their crates apart by where the sources
    // are. Those the knowledge base describes, any version, have their sites recorded; its
    // algorithm and trait crates are not entered by the walk.
    let entries = |pkgs: &mut dyn Iterator<Item = &rcbom_manifest::Pkg>| -> String {
        let mut v: Vec<String> = pkgs
            .filter(|p| !p.local)
            .filter_map(|p| {
                p.lib_name
                    .as_ref()
                    .map(|n| format!("{n}={}", p.manifest_dir.display()))
            })
            .collect();
        v.sort();
        v.dedup();
        v.join("\n")
    };
    // and those of crypto packages it does not model: their calls are operations of unknown
    // algorithm (`p256::ecdh::diffie_hellman` from age)
    let kb_crates = entries(
        &mut man
            .packages
            .iter()
            .filter(|p| p.role.is_some() || p.unmodelled == Some(rcbom_kb::Unmodelled::Crypto)),
    );
    let stop: Vec<&rcbom_manifest::Pkg> = man
        .packages
        .iter()
        .filter(|p| matches!(p.role, Some(Role::Algorithm | Role::Trait)))
        .collect();
    let stop_crates = entries(&mut stop.iter().copied());
    // what the stop crates depend on (curve25519-dalek under ed25519-dalek): their
    // implementation, which the walk does not enter from them
    let impl_crates = {
        let mut seen: std::collections::BTreeSet<&rcbom_manifest::PackageId> = Default::default();
        let mut stack: Vec<&rcbom_manifest::PackageId> = stop
            .iter()
            .filter(|p| !p.local)
            .flat_map(|p| p.runtime_deps.iter())
            .collect();
        while let Some(id) = stack.pop() {
            if seen.insert(id)
                && let Some(p) = man.by_id(id)
            {
                stack.extend(p.runtime_deps.iter());
            }
        }
        entries(&mut seen.into_iter().filter_map(|id| man.by_id(id)))
    };

    // The library names two packages of the build share (rustls-webpki 0.101 and 0.102 are both
    // `webpki`): the driver writes each such crate with its identity wherever it names it
    // (`rcbom_facts::alias`), so that their functions are not one function to what joins by
    // path. Not a crate the knowledge base may name, by its library or its package: its
    // entries are compared with the names the facts write, and two versions of one of those
    // are one crate still. A line for each package of such a name: the name, the package's
    // identity (of its name and version: two compilations of one are one crate), and its
    // directory, by which the driver knows the package of a crate it sees.
    let dup_crates = {
        let mut by_name: std::collections::BTreeMap<&str, Vec<&rcbom_manifest::Pkg>> =
            Default::default();
        for p in &man.packages {
            if let Some(n) = &p.lib_name {
                by_name.entry(n.as_str()).or_default().push(p);
            }
        }
        by_name
            .into_iter()
            .filter(|(n, ps)| {
                ps.len() > 1
                    && !kb.names_crate(n)
                    && ps
                        .iter()
                        .all(|p| p.role.is_none() && !kb.names_crate(&p.name))
            })
            .flat_map(|(n, ps)| {
                ps.into_iter().map(move |p| {
                    format!(
                        "{n}\t{}\t{}",
                        rcbom_facts::identity(&p.name, &p.version.to_string()),
                        p.manifest_dir.display()
                    )
                })
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    // The standard library built from source with every body's MIR (`RCBOM_BUILD_STD`), as
    // Rupta's `PTA_BUILD_STD` does: the shipped one has MIR only for generic and inline
    // functions, and the points-to engine havocs calls into the others.
    let build_std = std::env::var_os("RCBOM_BUILD_STD").is_some();
    // Facts live next to the build cache: a crate cargo does not rebuild keeps its facts. Any
    // input of the driver other than the sources (the driver itself, the compiler, the crate
    // lists, features, profile, whether the points-to analysis runs) invalidates both.
    let stamp = format!(
        "{}\n{}\n{}\nkb={}\nstop={}\nimpl={}\n{:?}\nprofile={}\nlocal={:?}\nmax-instances={:?}\n\
         build-std={}\npta={:?}\ndup={dup_crates}\n{semantics}",
        driver.display(),
        std::fs::metadata(&driver)?
            .modified()
            .map(|t| format!("{t:?}"))
            .unwrap_or_default(),
        compiler.trim(),
        kb_crates,
        stop_crates,
        impl_crates,
        sel,
        a.profile,
        local_dirs,
        std::env::var("RCBOM_MAX_INSTANCES").ok(),
        build_std,
        std::env::var("RCBOM_PTA").ok()
    );
    let stamp_path = dir.join("stamp");
    if std::fs::read_to_string(&stamp_path).ok().as_deref() != Some(stamp.as_str()) {
        let _ = std::fs::remove_dir_all(dir);
    }
    std::fs::create_dir_all(facts_dir)?;
    std::fs::write(&stamp_path, &stamp)?;

    eprintln!("cbom: layer 2 (cargo +{TOOLCHAIN} check with rcbom-driver)");
    let ld = match std::env::var_os("LD_LIBRARY_PATH") {
        Some(old) => format!("{sysroot}/lib:{}", old.to_string_lossy()),
        None => format!("{sysroot}/lib"),
    };
    let mut cmd = Command::new("cargo");
    cmd.arg(format!("+{TOOLCHAIN}"))
        .arg("check")
        .args(sel.package_args())
        .args(sel.feature_args())
        .args([
            "--message-format=json-render-diagnostics",
            "--profile",
            a.profile.as_str(),
            "--manifest-path",
        ])
        .arg(&a.manifest_path)
        .arg("--target-dir")
        .arg(dir.join("target"))
        .env("RUSTC_WRAPPER", &driver)
        .env("RCBOM_OUT", facts_dir)
        .env("RCBOM_KB_CRATES", &kb_crates)
        .env("RCBOM_STOP_CRATES", &stop_crates)
        .env("RCBOM_IMPL_CRATES", &impl_crates)
        .env(rcbom_facts::DUP_CRATES_ENV, &dup_crates)
        .env("RCBOM_SEMANTICS", &semantics)
        .env("RCBOM_LOCAL_DIRS", local_dirs.join("\n"))
        .env("RCBOM_SYSROOT", &sysroot)
        // (not among what the facts are of: the compiler checks the walked crates again where
        // it changes, and no other)
        .env(rcbom_facts::ADVISORIES_ENV, questions)
        .env("LD_LIBRARY_PATH", ld);
    if build_std {
        cmd.arg("-Zbuild-std");
    }
    if sel.cross || build_std {
        cmd.arg("--target").arg(&sel.target);
    }
    // cargo's JSON messages on stdout, its diagnostics rendered on stderr as usual
    let out = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .output()
        .context("running cargo")?;
    if !out.status.success() {
        bail!("the project did not build with {TOOLCHAIN} and rcbom-driver");
    }
    // `compiler-artifact` messages name every unit of the build, including those cargo did not
    // need to rebuild: `.../deps/libaes_gcm-1a2b3c.rmeta` is unit `aes_gcm-1a2b3c`
    let mut units = std::collections::BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Ok(msg) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if msg["reason"] != "compiler-artifact" {
            continue;
        }
        for f in msg["filenames"].as_array().into_iter().flatten() {
            if let Some(stem) = f.as_str().and_then(|f| Path::new(f).file_stem()) {
                let stem = stem.to_string_lossy();
                units.insert(stem.strip_prefix("lib").unwrap_or(&stem).to_string());
            }
        }
    }
    Ok(units)
}
