//! The boundary check: every call of the walked code into a crypto package (`Reach::boundary`,
//! by the function it resolves to) is cited by an occurrence of its own call, or needs none for
//! a reason stated here. A call neither cited nor excused is cited by the check itself, as an
//! operation of unknown algorithm: nothing the walk reaches is left out.

use super::*;

/// What the check found over all artifacts' walks.
#[derive(Debug, Default)]
pub struct Coverage {
    /// The calls into a crypto package, one per position, call and callee.
    pub edges: usize,
    pub cited: usize,
    /// Calls the check cited itself: neither an occurrence's nor excused, an unknown operation
    /// where the call is.
    pub floor: usize,
    /// Of the calls the check cited itself, those it named: a call the standard library or a
    /// wrapper package makes for the program that the knowledge base names as an algorithm's
    /// function (`rand::random` under `Uuid::new_v4()`). Not counted in `floor`.
    pub named: usize,
    /// Calls that need no occurrence, by why: `entered` (into a protocol crate, whose code the
    /// walk enters: its own calls are checked), `internal` (between crypto packages without
    /// entries: their internals), `relay` (into a crypto package whose own calls are no
    /// operations), `step` (a step of a computation the call that ends it stands for),
    /// `awaited` (a future's body, made by a call checked itself), `named` (a function reaching
    /// the call as a value, cited where it is named), `not crypto` (a draw from a
    /// generator computing no cryptography), and the
    /// `[[aside]]` kinds (no operation: a view, a wipe, an accessor).
    pub excused: BTreeMap<String, usize>,
    /// Calls left out (none: the check cites them itself): (location, line, 0-based column,
    /// callee, calling function).
    pub uncited: Vec<(String, usize, usize, String, String)>,
    /// Every call and how it is accounted for, by position (`cargo cbom --boundary-list`).
    pub calls: Vec<Checked>,
}

/// One call the check accounts for.
#[derive(Debug)]
pub struct Checked {
    pub location: String,
    pub line: usize,
    /// 0-based, as an occurrence's offset.
    pub offset: usize,
    /// `cited`, `unknown` (cited by the check), `named` (cited by the check, by the operation
    /// the knowledge base names), or the reason it needs no occurrence.
    pub verdict: String,
    pub callee: String,
    /// The trait the callee is a method of or implements.
    pub trait_path: Option<String>,
    pub owner: String,
    /// Whose code the caller runs for (`Algorithm`, `Package`), when the crypto layer's.
    pub on_behalf: Option<rcbom_facts::Behalf>,
}

impl Checked {
    /// One tab-separated line: position, verdict, callee, trait, caller, on behalf of. Each
    /// name as `written` gives it (`Analysis::written`: a crate two packages of the build
    /// share a name for is said with its package, so that the calls of two versions' functions
    /// of one path are two rows that read apart).
    pub fn line(&self, written: impl Fn(&str) -> String) -> String {
        format!(
            "{}:{}:{}\t{}\t{}\t{}\t{}\t{}",
            self.location,
            self.line,
            self.offset,
            self.verdict,
            written(&self.callee),
            self.trait_path.as_deref().map_or("-".to_string(), &written),
            written(&self.owner),
            match self.on_behalf {
                Some(rcbom_facts::Behalf::Algorithm) => "algorithm",
                Some(rcbom_facts::Behalf::Package) => "package",
                None => "-",
            }
        )
    }
}

impl Coverage {
    /// `N calls into crypto packages: C cited, F cited by the check as unknown, E excused
    /// (entered a, internal b, ..)`; with `M cited by the check by name` when there are some.
    pub fn summary(&self) -> String {
        let excused: usize = self.excused.values().sum();
        let why: Vec<String> = self
            .excused
            .iter()
            .map(|(k, n)| format!("{k} {n}"))
            .collect();
        let left = if self.uncited.is_empty() {
            String::new()
        } else {
            format!(", {} not cited", self.uncited.len())
        };
        let named = if self.named == 0 {
            String::new()
        } else {
            format!(" {} cited by the check by name,", self.named)
        };
        format!(
            "{} calls into crypto packages: {} cited,{named} {} cited by the check as unknown, \
             {excused} excused ({}){left}",
            self.edges,
            self.cited,
            self.floor,
            why.join(", "),
        )
    }
}

/// An impl's method by its type's path: `<T as Tr>::m` is `T::m` (generic arguments removed:
/// `<Uniform<X> as From<Range<X>>>::from` is `Uniform::from`).
fn by_type(path: &str) -> String {
    if let Some(rest) = path.strip_prefix('<') {
        // the bracket's end and its top-level ` as `
        let (mut depth, mut close, mut as_at) = (0usize, None, None);
        for (i, c) in rest.char_indices() {
            match c {
                '<' => depth += 1,
                // (the `>` of a function type's `->` closes nothing)
                '>' if rest[..i].ends_with('-') => {}
                '>' if depth == 0 => {
                    close = Some(i);
                    break;
                }
                '>' => depth -= 1,
                ' ' if depth == 0 && as_at.is_none() && rest[i..].starts_with(" as ") => {
                    as_at = Some(i)
                }
                _ => {}
            }
        }
        if let (Some(c), Some(a)) = (close, as_at)
            && let Some(m) = rest[c..].strip_prefix(">::")
        {
            return format!(
                "{}::{}",
                matcher::strip_generics(&rest[..a]),
                matcher::strip_generics(m)
            );
        }
    }
    matcher::strip_generics(path)
}

/// Why a call into a crypto package needs no occurrence, if it needs none.
fn excuse<'k>(ctx: &'k Ctx<'_>, e: &rcbom_facts::BoundaryEdge) -> Option<&'k str> {
    let callee = &e.callee.krate;
    let path = by_type(&e.callee.path);
    let method = path.rsplit("::").next().unwrap_or_default().to_string();
    let in_crate = path
        .strip_prefix(&format!("{}::", callee.name))
        .unwrap_or(&path);
    // what the knowledge base says is no operation (`[[aside]]`: a view, a wipe, an accessor,
    // a function of an error type)
    if let Some(a) = ctx.kb.aside(
        &callee.name,
        in_crate,
        e.trait_path.as_deref(),
        ctx.implemented(&path),
    ) {
        return Some(&a.name);
    }
    // a draw from a generator that computes no cryptography (`SmallRng`: `[unmodelled]
    // not_crypto`) is no operation
    if e.types.iter().any(|t| {
        let name = t.rsplit("::").next().unwrap_or(t);
        ctx.kb.not_crypto.iter().any(|n| n == name)
    }) {
        return Some("not crypto");
    }
    // a function reaching the call as a value (`Some(blake3::hash)` called through the
    // closure's parameter): cited where it is named (`Call::value`)
    if e.through_value {
        return Some("named");
    }
    let caller = &e.owner.krate;
    // a closure (or `async` body) the crypto package made, run by a dependency it was handed to
    // (a runtime, a parser combinator): the package's own code, whose calls are checked, made
    // by a call into the package that is checked too (not the program's own call of it)
    let program_caller = ctx
        .package_of_crate(&caller.name, &caller.stable_id)
        .is_none_or(|p| ctx.local.contains(&p));
    if path.contains("{closure") && !program_caller {
        return Some("internal");
    }
    // a future's body polled where it is awaited (`listen(..).await`): the call of the `async
    // fn` making it is the call into the package, checked itself
    if e.coroutine {
        return Some("awaited");
    }
    // the code of an algorithm or trait crate, any version (p521 0.13 into elliptic-curve):
    // an algorithm's implementation
    let algorithm_caller = ctx
        .kb_entry(caller)
        .is_some_and(|c| matches!(c.role, Role::Algorithm | Role::Trait));
    let step = ctx.kb.step(&method) || ctx.kb.step_trait(e.trait_path.as_deref());
    match ctx.kb_entry(callee).map(|c| c.role) {
        Some(Role::Protocol) => Some("entered"),
        // an algorithm or trait crate: the call is the fact, but inside an algorithm's own
        // implementation (subtle's generic code run on curve25519-dalek's field elements), and
        // for a stream's step at a version not covered (at one covered, it is cited beside the
        // call ending the stream)
        Some(_) if algorithm_caller || e.on_behalf == Some(rcbom_facts::Behalf::Algorithm) => {
            Some("internal")
        }
        Some(_) => (!ctx.supported(callee) && step).then_some("step"),
        None => {
            let crypto_caller = (ctx.is_unmodelled(caller) || ctx.kb_entry(caller).is_some())
                && ctx
                    .package_of_crate(&caller.name, &caller.stable_id)
                    .is_some_and(|p| !ctx.local.contains(&p));
            if crypto_caller || e.on_behalf.is_some() {
                Some("internal")
            } else if ctx.kb.relay(&callee.name) {
                Some("relay")
            } else if step {
                Some("step")
            } else {
                None
            }
        }
    }
}

/// The check over the walks of `facts`, against the occurrences of `assets` and `protocols`;
/// a call neither cited nor excused gets an occurrence in `assets` (and its package `usage`).
pub(super) fn check(
    ctx: &Ctx<'_>,
    man: &Manifest,
    facts: &[CrateFacts],
    assets: &mut BTreeMap<String, Asset>,
    protocols: &BTreeMap<String, Protocol>,
    usage: &mut HashMap<(String, String), Usage>,
) -> Coverage {
    // (an occurrence cites the calls it stands for; one without, a position)
    let mut cited: HashSet<(String, usize, usize, Option<rcbom_facts::CallId>)> = HashSet::new();
    // (and the functions named in a static's or a constant's own code, by item: an edge of a
    // function held in that item, where other code names the item)
    let mut held: HashSet<(String, String)> = HashSet::new();
    for o in assets
        .values()
        .flat_map(|a| &a.occurrences)
        .chain(protocols.values().flat_map(|p| &p.occurrences))
    {
        let at = (o.location.clone(), o.line, o.offset);
        cited.insert((at.0.clone(), at.1, at.2, None));
        for c in &o.calls {
            cited.insert((at.0.clone(), at.1, at.2, Some(c.clone())));
        }
        for (line, offset, calls) in &o.merged {
            cited.insert((at.0.clone(), *line, *offset, None));
            for c in calls {
                cited.insert((at.0.clone(), *line, *offset, Some(c.clone())));
            }
        }
        // (a call through a pointer: the function it runs, where that is named)
        for (location, line, offset) in &o.named {
            cited.insert((location.clone(), *line, *offset, None));
        }
        held.extend(o.held.iter().cloned());
    }
    let mut out = Coverage::default();
    // the calls, once each (the same call in two artifacts' walks is one), with the artifacts
    // reaching it
    let mut calls: Vec<(String, &rcbom_facts::BoundaryEdge, BTreeSet<String>, &Path)> = Vec::new();
    let mut index: HashMap<(String, usize, usize, String, Option<rcbom_facts::CallId>), usize> =
        HashMap::new();
    for f in facts {
        let Some(reach) = &f.reach else { continue };
        let cwd = Path::new(&f.krate.cwd);
        for e in &reach.boundary {
            let path = {
                let p = PathBuf::from(&e.span.file);
                if p.is_absolute() { p } else { cwd.join(p) }
            };
            let location = man.location(&path);
            let key = (
                location.clone(),
                e.span.line,
                e.span.col.saturating_sub(1),
                e.callee.path.clone(),
                e.call.clone(),
            );
            match index.get(&key) {
                Some(&i) => {
                    calls[i].2.insert(reach.artifact.clone());
                }
                None => {
                    index.insert(key, calls.len());
                    calls.push((location, e, BTreeSet::from([reach.artifact.clone()]), cwd));
                }
            }
        }
    }
    for (location, e, artifacts, cwd) in calls {
        // (a file of the facts, as the CBOM names it)
        let named = |f: &str| {
            let p = PathBuf::from(f);
            man.location(&if p.is_absolute() { p } else { cwd.join(p) })
        };
        let offset = e.span.col.saturating_sub(1);
        out.edges += 1;
        let own = cited.contains(&(location.clone(), e.span.line, offset, e.call.clone()))
            || (e.call.is_none() && cited.contains(&(location.clone(), e.span.line, offset, None)))
            || e.held_in.as_ref().is_some_and(|(item, ids)| {
                ids.iter()
                    .any(|f| held.contains(&(item.clone(), f.clone())))
            });
        let verdict = if own {
            out.cited += 1;
            "cited".to_string()
        } else if let Some(why) = excuse(ctx, e) {
            *out.excused.entry(why.to_string()).or_default() += 1;
            why.to_string()
        } else if floor(ctx, e, &location, &named, artifacts, assets, usage) {
            out.named += 1;
            "named".to_string()
        } else {
            out.floor += 1;
            "unknown".to_string()
        };
        out.calls.push(Checked {
            location,
            line: e.span.line,
            offset,
            verdict,
            callee: e.callee.path.clone(),
            trait_path: e.trait_path.clone(),
            owner: e.owner.path.clone(),
            on_behalf: e.on_behalf,
        });
    }
    out.calls.sort_by(|a, b| {
        (&a.location, a.line, a.offset, &a.callee).cmp(&(&b.location, b.line, b.offset, &b.callee))
    });
    out
}

/// A call the check cites itself: an operation of unknown algorithm of the callee's package,
/// at the call, saying the knowledge base gives the call no meaning. A call the standard
/// library or a wrapper package makes on the program's behalf is cited at the program's call
/// into it, by the function called there; when the knowledge base names the call made (a
/// `[[fn]]` entry: `rand::random`), by that operation (and then the result is `true`).
fn floor(
    ctx: &Ctx<'_>,
    e: &rcbom_facts::BoundaryEdge,
    location: &str,
    files: crate::witness::Named,
    artifacts: BTreeSet<String>,
    assets: &mut BTreeMap<String, Asset>,
    usage: &mut HashMap<(String, String), Usage>,
) -> bool {
    let provider = ctx.package_of_crate(&e.callee.krate.name, &e.callee.krate.stable_id);
    let package = ctx
        .package_of_crate(&e.owner.krate.name, &e.owner.krate.stable_id)
        .unwrap_or_default();
    let of = match &provider {
        Some((n, v)) => format!(" of {n} {v}"),
        None => String::new(),
    };
    // what the knowledge base says the call does, when it names it as an operation
    // (`Signer::try_sign`: a signature) the analysis gave no occurrence
    let bare = by_type(&e.callee.path);
    let op = ctx.kb.operation_of(
        &e.callee.krate.name,
        &e.callee.krate.stable_id,
        bare.strip_prefix(&format!("{}::", e.callee.krate.name))
            .unwrap_or(&bare),
    );
    let (primitive, function) = match op {
        Some(op) if !op.setup && !op.function.is_empty() => {
            (op.primitive.clone(), op.function.clone())
        }
        _ => (UNKNOWN.to_string(), UNKNOWN.to_string()),
    };
    let does = if function == UNKNOWN {
        ": what it does is not known".to_string()
    } else {
        String::new()
    };
    // whose the function called at the position is: the standard library's, or a wrapper
    // package's (`[semantics] wrappers`: uuid's `Uuid::new_v4`)
    let entry_of = |f: &str| {
        if matches!(f.split("::").next(), Some("core" | "std" | "alloc")) {
            "the standard library's "
        } else {
            ""
        }
    };
    // (a function the code here does not name: the item of another crate it names, whose value
    // holds the function)
    let in_holder = match &e.holder {
        Some(h) => format!("in `{}` named ", short(&h.path)),
        None => String::new(),
    };
    let reason = match &e.std_entry {
        None if e.value => format!(
            "the boundary check: `{}`{of} is held as a value {}here, which nothing else in the \
             CBOM accounts for{does}",
            short(&e.callee.path),
            in_holder
        ),
        Some(f) => format!(
            "the boundary check: {}`{}` runs `{}`{of} here, a call nothing else in the CBOM \
             accounts for{does}",
            entry_of(f),
            short(f),
            short(&e.callee.path)
        ),
        None => format!(
            "the boundary check: `{}`{of}, a call nothing else in the CBOM accounts for{does}",
            short(&e.callee.path)
        ),
    };
    // a call made for the program (by the standard library, by a wrapper package) that the
    // knowledge base names as an algorithm's function (`rand::random`, `getrandom::fill` under
    // `Uuid::new_v4()`): that operation, at the program's call, not an unknown one
    let supported = |k: &rcbom_facts::CrateRef| ctx.supported(k);
    let method = bare.rsplit("::").next().unwrap_or_default();
    // (the type a call named by its type is a function of, as the occurrence says it: the
    // callee's path may name the impl's parameters, `<CoreWrapper<T> as Default>::default`)
    let mut by_type = None;
    let named = (e.std_entry.is_some() || e.value)
        .then(|| match_fn(ctx.kb, &e.callee, None, &[], &[], &[], &supported))
        .flatten()
        .filter(|m| m.algo.material.is_none() && m.algo.open.is_empty())
        .and_then(|m| {
            let f = m
                .algo
                .implied_use
                .clone()
                .or_else(|| ctx.kb.use_of(method, &m.algo.primitive))?;
            Some((m, Some(f)))
        })
        // or a function of a type the knowledge base names whole (`<SipHasher13 as Hasher>::
        // write` under `map.insert(k, v)`: SipHash-1-3): the use its name is, or the type's
        // setup, as a call of it the code writes would be
        .or_else(|| {
            if e.std_entry.is_none() && !e.value {
                return None;
            }
            let t = e.self_ty.as_ref()?;
            let m = matcher::match_types(ctx.kb, std::slice::from_ref(t), &supported)
                .into_iter()
                .find(|(m, outer)| {
                    outer.is_none() && m.algo.material.is_none() && m.algo.open.is_empty()
                })?
                .0;
            let f = ctx.kb.use_of(method, &m.algo.primitive);
            by_type = Some(type_text(t));
            Some((m, f))
        });
    let is_named = named.is_some();
    let (mut m, function, detail) = match (named, &e.std_entry) {
        (Some((mut m, f)), Some(entry)) => {
            m.provider_crates.clear();
            let setup = if f.is_none() {
                format!("{method}: setup, not a use; ")
            } else {
                String::new()
            };
            let on = match &by_type {
                Some(t) => format!(", a function of `{t}`"),
                None => String::new(),
            };
            let d = format!(
                "{setup}run for this call by {}`{}`: `{}`{of}{on}",
                entry_of(entry),
                short(entry),
                short(&e.callee.path)
            );
            (m, f, d)
        }
        // a function held as a value that no naming in the CBOM accounts for
        (Some((mut m, f)), None) => {
            m.provider_crates.clear();
            let setup = if f.is_none() {
                format!("{method}: setup, not a use; ")
            } else {
                String::new()
            };
            let on = match &by_type {
                Some(t) => format!(", a function of `{t}`"),
                None => String::new(),
            };
            let d = format!(
                "{setup}held as a value {in_holder}here: `{}`{of}{on}",
                short(&e.callee.path)
            );
            (m, f, d)
        }
        _ => (
            Match {
                name: UNKNOWN.to_string(),
                algo: Algo {
                    asset: UNKNOWN.to_string(),
                    primitive: primitive.clone(),
                    functions: vec![function.clone()],
                    ..Algo::default()
                },
                params: BTreeMap::new(),
                values: BTreeMap::new(),
                components: BTreeSet::new(),
                providers: BTreeSet::new(),
                provider_crates: Vec::new(),
            },
            Some(function),
            format!("algorithm unresolved: {reason}"),
        ),
    };
    m.providers.extend(provider.clone());
    if let Some(p) = provider {
        usage.insert(p, Usage::Reachable);
    }
    let occ = Occurrence {
        purpose: None,
        hybrid: None,
        location: location.to_string(),
        line: e.span.line,
        offset: e.span.col.saturating_sub(1),
        symbol: without_lifetimes(e.std_entry.as_ref().unwrap_or(&e.callee.path)),
        kind: Kind::Call,
        tier: Tier::Reachable,
        function: function.clone(),
        owner: short(&e.owner.name),
        macro_tag: e
            .expansion
            .as_ref()
            .filter(|x| x.kind != rcbom_facts::MacroKind::Desugaring)
            .map(|x| (x.kind, x.macro_name.clone())),
        line_text: e.line_text.clone(),
        code: e.text.clone(),
        // (with where the compiler records the call's item, and a macro's code)
        detail: std::iter::once(detail)
            .chain(
                e.owner_at
                    .iter()
                    .map(|at| crate::witness::owner(at, &short(&e.owner.name), files)),
            )
            .chain(
                e.expansion
                    .iter()
                    .map(|x| crate::witness::expanded(x, files)),
            )
            .chain(crate::witness::input_of(&e.input_of, files))
            .collect(),
        package,
        provenance: Vec::new(),
        note: None,
        generic_body: e.owner.kind == OwnerKind::Fn && is_def_hash(&e.owner.id),
        via: Vec::new(),
        via_all: BTreeSet::new(),
        merged: Vec::new(),
        named: BTreeSet::new(),
        held: BTreeSet::new(),
        artifacts,
        calls: e.call.iter().cloned().collect(),
    };
    let a = assets.entry(m.key()).or_insert_with(|| Asset {
        key: m.key(),
        name: m.name.clone(),
        algo: m.algo.clone(),
        params: BTreeMap::new(),
        occurrences: Vec::new(),
        components: BTreeSet::new(),
        providers: BTreeSet::new(),
        entry_notes: BTreeSet::new(),
    });
    a.entry_notes.insert(None);
    a.providers.extend(m.providers.iter().cloned());
    if let Some(function) = function
        && !a.algo.functions.contains(&function)
    {
        a.algo.functions.push(function);
        a.algo.functions.sort();
    }
    match a.occurrences.iter_mut().find(|o| {
        o.location == occ.location
            && o.line == occ.line
            && o.offset == occ.offset
            && o.symbol == occ.symbol
    }) {
        Some(o) => {
            o.artifacts.extend(occ.artifacts);
            o.calls.extend(occ.calls);
            // (a use beside a setup run for the same call: the call is that use)
            if o.function.is_none() {
                o.function = occ.function;
            }
            for d in occ.detail {
                if !o.detail.contains(&d) {
                    o.detail.push(d);
                }
            }
        }
        None => a.occurrences.push(occ),
    }
    is_named
}

/// A type as an occurrence writes it: its path with its arguments
/// (`digest::core_api::wrapper::CoreWrapper<md5::Md5Core>`).
pub(crate) fn type_text(t: &rcbom_facts::TyTree) -> String {
    use rcbom_facts::TyTree;
    let list = |ts: &[TyTree]| ts.iter().map(type_text).collect::<Vec<_>>().join(", ");
    match t {
        TyTree::Adt { path, args, .. } if args.is_empty() => path.clone(),
        TyTree::Adt { path, args, .. } => format!("{path}<{}>", list(args)),
        TyTree::Ref(t) => format!("&{}", type_text(t)),
        TyTree::Slice(t) => format!("[{}]", type_text(t)),
        TyTree::Array(t, Some(n)) => format!("[{}, {n}]", type_text(t)),
        TyTree::Array(t, None) => format!("[{}, _]", type_text(t)),
        TyTree::Tuple(ts) => format!("({})", list(ts)),
        TyTree::Const(Some(n)) => n.to_string(),
        TyTree::Const(None) => "_".to_string(),
        TyTree::Dyn(ts) => format!("dyn {}", ts.join(" + ")),
        TyTree::Param(p) | TyTree::Other(p) => p.replace(['`', ';'], " "),
    }
}

/// A path without its lifetimes (`<&'a EdwardsPoint as Mul<&'b Scalar>>::mul`: `<&EdwardsPoint
/// as Mul<&Scalar>>::mul`), as code names it.
fn without_lifetimes(path: &str) -> String {
    let mut out = String::new();
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' {
            while chars
                .next_if(|c| c.is_alphanumeric() || *c == '_')
                .is_some()
            {}
            // (`'a ` before a type, `'_, ` in a list)
            if chars.next_if_eq(&' ').is_none() {
                chars.next_if_eq(&',');
                chars.next_if_eq(&' ');
            }
            continue;
        }
        out.push(c);
    }
    // (generic arguments that were lifetimes only)
    out.replace("::<>", "").replace("<>", "")
}

#[cfg(test)]
mod tests {
    use super::by_type;

    #[test]
    fn a_row_says_the_package_of_a_crate_that_shares_its_name() {
        // two calls alike but for the version of the callee's package: two rows that read apart
        let id = |n: u8| format!("{:016x}", n);
        let versions: std::collections::BTreeMap<String, (String, String)> = [
            (id(1), ("rustls-webpki".to_string(), "0.101.7".to_string())),
            (id(2), ("rustls-webpki".to_string(), "0.103.1".to_string())),
        ]
        .into();
        // (as `Analysis::written`)
        let written = |s: &str| {
            format!(
                "{}{}",
                rcbom_facts::real(s),
                crate::cbom::crate_tags(s, &versions)
            )
        };
        let row = |n: u8| super::Checked {
            location: "untrusted-0.9.0/src/input.rs".to_string(),
            line: 69,
            offset: 21,
            verdict: "internal".to_string(),
            callee: format!(
                "{}::cert::version3::{{closure#0}}",
                rcbom_facts::alias("webpki", &id(n))
            ),
            trait_path: None,
            owner: "untrusted::input::Input::<'a>::read_all".to_string(),
            on_behalf: Some(rcbom_facts::Behalf::Algorithm),
        };
        assert_eq!(
            row(1).line(written),
            "untrusted-0.9.0/src/input.rs:69:21\tinternal\twebpki::cert::version3::{closure#0} \
             [crate webpki: rustls-webpki 0.101.7]\t-\tuntrusted::input::Input::<'a>::read_all\t\
             algorithm"
        );
        assert_eq!(
            row(2).line(written).split('\t').nth(2),
            Some("webpki::cert::version3::{closure#0} [crate webpki: rustls-webpki 0.103.1]")
        );
    }

    #[test]
    fn paths_without_lifetimes() {
        assert_eq!(
            super::without_lifetimes(
                "<&'a curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Mul<&'b \
                 curve25519_dalek::scalar::Scalar>>::mul"
            ),
            "<&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Mul<&\
             curve25519_dalek::scalar::Scalar>>::mul"
        );
        assert_eq!(
            super::without_lifetimes("aws_lc_rs::cipher::streaming::BufferUpdate::<'_>::written"),
            "aws_lc_rs::cipher::streaming::BufferUpdate::written"
        );
    }

    #[test]
    fn impl_methods_by_their_type() {
        assert_eq!(
            by_type("<ring::hkdf::Algorithm as ring::hkdf::KeyType>::len"),
            "ring::hkdf::Algorithm::len"
        );
        assert_eq!(
            by_type(
                "<rand::distributions::uniform::Uniform<X> as \
                 core::convert::From<core::ops::range::Range<X>>>::from"
            ),
            "rand::distributions::uniform::Uniform::from"
        );
        assert_eq!(
            by_type("ring::aead::Aad::<[u8; 12]>::from"),
            "ring::aead::Aad::from"
        );
    }
}
