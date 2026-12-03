//! Names, defining paths, positions and type trees of the items the facts cite.

use super::*;

/// A type's kind, read without the panic `rustc_public` has for the type of an `async` closure
/// (`CoroutineClosure`: "FIXME(async_closures): Lower these to SMIR"): that one is built here,
/// from the compiler's own type. Every reading of a type's kind in this crate goes through it:
/// a caught panic would lose what was being read with it (a coercion to a trait object of a
/// type holding such a closure, and the methods the object runs).
pub(crate) trait KindOf {
    fn kind_of(&self) -> TyKind;
}
impl KindOf for Ty {
    #[allow(clippy::disallowed_methods)]
    fn kind_of(&self) -> TyKind {
        rustc_middle::ty::tls::with(|tcx| match rustc_internal::internal(tcx, *self).kind() {
            rustc_middle::ty::CoroutineClosure(def, args) => {
                TyKind::RigidTy(RigidTy::CoroutineClosure(
                    rustc_public::ty::CoroutineClosureDef(rustc_internal::stable(*def)),
                    GenericArgs(
                        args.iter()
                            .map(|a| rustc_internal::stable(a.kind()))
                            .collect(),
                    ),
                ))
            }
            _ => self.kind(),
        })
    }
}
pub(crate) fn crate_ref(tcx: TyCtxt<'_>, did: rustc_span::def_id::DefId) -> CrateRef {
    CrateRef {
        name: crate_name(tcx, did.krate),
        stable_id: format!("{:016x}", tcx.stable_crate_id(did.krate).as_u64()),
    }
}
/// A crate name two packages of the build share, with the crates of that name this compilation
/// sees and the name each is written with (`rcbom_facts::alias`).
type Dup = (String, Vec<(rustc_span::def_id::CrateNum, String)>);
thread_local! {
    /// The crate names two packages of the build share (`rcbom_facts::DUP_CRATES_ENV`) that
    /// this compilation sees, each with the crates of that name and the name each is written
    /// with (`rcbom_facts::alias`).
    static DUPS: std::cell::OnceCell<Vec<Dup>> =
        const { std::cell::OnceCell::new() };
    /// The names of `DUPS` a path was written with and no identity (`named`): the facts say so
    /// (`CrateInfo::unaliased`).
    static UNALIASED: std::cell::RefCell<std::collections::BTreeSet<String>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}
/// The identity of the package a crate is of, among `packages` (each its directory and its
/// identity): the one whose directory the crate's root file `root` is in, the innermost; or,
/// the root being a remapped name (`--remap-path-prefix`), the one whose directory's own name
/// is a part of it. None where no package, or packages of two identities, are found so.
fn package_identity<'p>(
    root: &std::path::Path,
    packages: &'p [(std::path::PathBuf, String)],
) -> Option<&'p str> {
    if let Some((_, id)) = packages
        .iter()
        .filter(|(d, _)| root.starts_with(d))
        .max_by_key(|(d, _)| d.components().count())
    {
        return Some(id);
    }
    let mut by_name = packages.iter().filter(|(d, _)| {
        d.file_name()
            .is_some_and(|n| root.components().any(|c| c.as_os_str() == n))
    });
    let (_, id) = by_name.next()?;
    by_name.all(|(_, other)| other == id).then_some(id.as_str())
}
fn with_dups<R>(tcx: TyCtxt<'_>, f: impl FnOnce(&[Dup]) -> R) -> R {
    DUPS.with(|d| {
        f(d.get_or_init(|| {
            // (each name with its packages: the directory, the identity)
            let mut packages: HashMap<String, Vec<(std::path::PathBuf, String)>> = HashMap::new();
            for l in std::env::var(rcbom_facts::DUP_CRATES_ENV)
                .unwrap_or_default()
                .lines()
            {
                let mut parts = l.split('\t');
                if let (Some(name), Some(id), Some(dir)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    packages
                        .entry(name.to_string())
                        .or_default()
                        .push((std::path::PathBuf::from(dir), id.to_string()));
                }
            }
            if packages.is_empty() {
                return Vec::new();
            }
            let cwd = std::env::current_dir().unwrap_or_default();
            let mut out: Vec<Dup> = Vec::new();
            for &c in tcx
                .crates(())
                .iter()
                .chain(std::iter::once(&rustc_span::def_id::LOCAL_CRATE))
            {
                let name = tcx.crate_name(c).to_string();
                let Some(of) = packages.get(&name) else {
                    continue;
                };
                // the package the crate is of, by where its root file is (as `Cx::crate_root`):
                // a compilation of that package, whichever. A crate whose package is not found
                // is written by its name alone, which the reading back of the facts finds
                // (`CrateInfo::unaliased`): the name is then one crate to the analysis
                let root = match tcx
                    .sess
                    .source_map()
                    .span_to_filename(tcx.def_span(c.as_def_id()))
                {
                    n @ rustc_span::FileName::Real(_) => {
                        Some(cwd.join(n.prefer_local_unconditionally().to_string()))
                    }
                    _ => None,
                };
                let a = root
                    .and_then(|r| package_identity(&r, of))
                    .map_or_else(|| name.clone(), |id| rcbom_facts::alias(&name, id));
                match out.iter_mut().find(|(n, _)| *n == name) {
                    Some((_, v)) => v.push((c, a)),
                    None => out.push((name, vec![(c, a)])),
                }
            }
            out
        }))
    })
}
/// The crate names of `rcbom_facts::DUP_CRATES_ENV` this compilation sees a crate of.
pub(crate) fn dup_names(tcx: TyCtxt<'_>) -> Vec<String> {
    with_dups(tcx, |d| d.iter().map(|(n, _)| n.clone()).collect())
}
/// The names a path was written with and no identity, so far (`named`).
pub(crate) fn unaliased() -> Vec<String> {
    UNALIASED.with(|u| u.borrow().iter().cloned().collect())
}
/// A crate's name as the facts write it: its own, or with its identity where two packages of
/// the build share the name (`rcbom_facts::alias`).
pub(crate) fn crate_name(tcx: TyCtxt<'_>, c: rustc_span::def_id::CrateNum) -> String {
    with_dups(tcx, |d| {
        d.iter()
            .flat_map(|(_, v)| v)
            .find(|(k, _)| *k == c)
            .map(|(_, a)| a.clone())
    })
    .unwrap_or_else(|| tcx.crate_name(c).to_string())
}
/// The crates a type, or generic arguments, may be printed with the names of. Every crate the
/// compiler names printing them is among these: each item's by its defining path
/// (`crates_of_def`: a closure of `<a::T as b::Tr>::f` names `a` and `b`), a function item's
/// also by its signature, which is printed with it (`fn(&a::T) -> b::U {c::f}`), an opaque
/// type's by its bounds (`impl a::Tr<b::T>`); a closure's not by what it captures, which is
/// not printed.
pub(crate) fn crates_in<'tcx>(
    tcx: TyCtxt<'tcx>,
    v: impl rustc_middle::ty::TypeVisitable<TyCtxt<'tcx>>,
) -> Vec<rustc_span::def_id::CrateNum> {
    let mut c = CratesIn {
        tcx,
        out: Vec::new(),
        defs: Vec::new(),
    };
    v.visit_with(&mut c);
    c.out
}
struct CratesIn<'tcx> {
    tcx: TyCtxt<'tcx>,
    out: Vec<rustc_span::def_id::CrateNum>,
    /// (the items whose paths were read: each once)
    defs: Vec<rustc_span::def_id::DefId>,
}
impl<'tcx> CratesIn<'tcx> {
    /// The crates the defining path of `did` names: its own, and those of the type and the
    /// trait of each impl it is in.
    fn def(&mut self, did: rustc_span::def_id::DefId) -> bool {
        use rustc_middle::ty::TypeVisitable;
        if self.defs.contains(&did) {
            return false;
        }
        self.defs.push(did);
        self.out.push(did.krate);
        let tcx = self.tcx;
        let mut at = tcx.opt_parent(did);
        while let Some(d) = at {
            if matches!(tcx.def_kind(d), rustc_hir::def::DefKind::Impl { .. })
                && !self.defs.contains(&d)
            {
                self.defs.push(d);
                tcx.type_of(d).skip_binder().visit_with(self);
                if let Some(t) = tcx.impl_opt_trait_ref(d) {
                    self.out.push(t.skip_binder().def_id.krate);
                    t.skip_binder().args.visit_with(self);
                }
            }
            at = tcx.opt_parent(d);
        }
        true
    }
}
impl<'tcx> rustc_middle::ty::TypeVisitor<TyCtxt<'tcx>> for CratesIn<'tcx> {
    fn visit_ty(&mut self, t: rustc_middle::ty::Ty<'tcx>) {
        use rustc_middle::ty::{self, TypeSuperVisitable, TypeVisitable};
        match t.kind() {
            ty::Adt(d, _) => {
                self.def(d.did());
            }
            ty::Foreign(d) => {
                self.def(*d);
            }
            ty::FnDef(d, args) => {
                self.def(*d);
                self.tcx
                    .fn_sig(*d)
                    .instantiate(self.tcx, args.skip_binder())
                    .skip_normalization()
                    .visit_with(self);
            }
            ty::Closure(d, args) => {
                self.def(*d);
                args.as_closure().parent_args().visit_with(self);
                return;
            }
            ty::Coroutine(d, args) => {
                self.def(*d);
                args.as_coroutine().parent_args().visit_with(self);
                return;
            }
            ty::CoroutineClosure(d, args) => {
                self.def(*d);
                args.as_coroutine_closure().parent_args().visit_with(self);
                return;
            }
            ty::CoroutineWitness(d, _) => {
                self.def(*d);
            }
            ty::Alias(_, a) => match a.kind {
                ty::AliasTyKind::Projection { def_id } => {
                    self.def(def_id);
                }
                ty::AliasTyKind::Inherent { def_id } => {
                    self.def(def_id);
                }
                ty::AliasTyKind::Free { def_id } => {
                    self.def(def_id);
                }
                ty::AliasTyKind::Opaque { def_id } => {
                    if self.def(def_id) {
                        for (clause, _) in self.tcx.explicit_item_bounds(def_id).skip_binder() {
                            // (the bound's trait, then the types it is written with)
                            if let Some(t) = clause.as_trait_clause() {
                                self.def(t.def_id());
                            }
                            clause.visit_with(self);
                        }
                    }
                }
            },
            ty::Dynamic(preds, ..) => {
                for p in preds.iter() {
                    match p.skip_binder() {
                        ty::ExistentialPredicate::Trait(t) => self.def(t.def_id),
                        ty::ExistentialPredicate::Projection(p) => self.def(p.def_id),
                        ty::ExistentialPredicate::AutoTrait(d) => self.def(d),
                    };
                }
            }
            _ => {}
        }
        t.super_visit_with(self)
    }
    fn visit_const(&mut self, c: rustc_middle::ty::Const<'tcx>) {
        use rustc_middle::ty::{self, TypeSuperVisitable};
        // (a constant not evaluated is printed by its path)
        if let ty::ConstKind::Alias(_, a) = c.kind() {
            match a.kind {
                ty::AliasConstKind::Projection { def_id } => self.def(def_id),
                ty::AliasConstKind::InherentSelf { def_id } => self.def(def_id),
                ty::AliasConstKind::InherentImpl { def_id } => self.def(def_id),
                ty::AliasConstKind::Free { def_id } => self.def(def_id),
                ty::AliasConstKind::Anon { def_id } => self.def(def_id),
            };
        }
        c.super_visit_with(self)
    }
}
/// The crates the defining path of an item names: its own, and those of the type and the trait
/// of each impl it is in (`<a::T as b::Tr>::f`).
pub(crate) fn crates_of_def(
    tcx: TyCtxt<'_>,
    did: rustc_span::def_id::DefId,
) -> Vec<rustc_span::def_id::CrateNum> {
    let mut c = CratesIn {
        tcx,
        out: Vec::new(),
        defs: Vec::new(),
    };
    c.def(did);
    c.out
}
pub(crate) fn def_ref_internal(tcx: TyCtxt<'_>, did: rustc_span::def_id::DefId) -> DefRef {
    DefRef {
        krate: crate_ref(tcx, did),
        path: path_of(tcx, did),
        id: def_hash(tcx, did),
    }
}
/// The defining path of an item, crate first: the same whichever crate prints it, and not
/// through re-exports (`crypto_common::KeyInit::new_from_slice`, not
/// `aes_gcm::KeyInit::new_from_slice` in one crate and `chacha20poly1305::KeyInit::..` in
/// another).
pub(crate) fn path_of(tcx: TyCtxt<'_>, did: rustc_span::def_id::DefId) -> String {
    use rustc_middle::ty::print::{
        with_crate_prefix, with_no_trimmed_paths, with_no_visible_paths,
    };
    let p = with_crate_prefix!(with_no_visible_paths!(with_no_trimmed_paths!(
        tcx.def_path_str(did)
    )));
    local_crate_name(tcx, p, &|| crates_of_def(tcx, did))
}
/// The crate's own structs, enums and unions that implement one of `traits` (defining paths),
/// by path, with those traits: read from the crate's impls (`impl Error for PError`).
pub(crate) fn implementors(
    tcx: TyCtxt<'_>,
    traits: &[String],
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut out: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    if traits.is_empty() {
        return out;
    }
    for (&tr, impls) in tcx.all_local_trait_impls(()) {
        let name = path_of(tcx, tr);
        if !traits.contains(&name) {
            continue;
        }
        for &i in impls {
            if let Some(adt) = tcx.type_of(i).skip_binder().ty_adt_def()
                && adt.did().is_local()
            {
                out.entry(path_of(tcx, adt.did()))
                    .or_default()
                    .push(name.clone());
            }
        }
    }
    for v in out.values_mut() {
        v.sort();
        v.dedup();
    }
    out
}
/// An instance's path with its generic arguments, printed the same way as `path_of`.
pub(crate) fn instance_name(tcx: TyCtxt<'_>, inst: &Instance) -> String {
    use rustc_middle::ty::print::{
        with_crate_prefix, with_no_trimmed_paths, with_no_visible_paths,
    };
    let i = rustc_internal::internal(tcx, inst);
    let p = with_crate_prefix!(with_no_visible_paths!(with_no_trimmed_paths!(
        tcx.def_path_str_with_args(i.def_id(), i.args)
    )));
    local_crate_name(tcx, p, &|| {
        let mut c = crates_of_def(tcx, i.def_id());
        c.extend(crates_in(tcx, i.args));
        c
    })
}
/// A struct's type arguments, printed as `path_of` prints paths, regions erased: `None` when it
/// has none, or when they are not known yet (a generic function's own parameters).
pub(crate) fn adt_args<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: rustc_middle::ty::GenericArgsRef<'tcx>,
) -> Option<String> {
    use rustc_middle::ty::print::{
        with_crate_prefix, with_no_trimmed_paths, with_no_visible_paths,
    };
    let tys: Vec<_> = args.types().collect();
    if tys.is_empty() || args.has_non_region_param() {
        return None;
    }
    let p = tys
        .iter()
        .map(|t| {
            let t = tcx.erase_and_anonymize_regions(*t);
            with_crate_prefix!(with_no_visible_paths!(with_no_trimmed_paths!(format!(
                "{t}"
            ))))
        })
        .collect::<Vec<_>>()
        .join(", ");
    Some(local_crate_name(tcx, p, &|| crates_in(tcx, args)))
}
/// `crate::` (how rustc prints the local crate under `with_crate_prefix!`) as the crate's name:
/// `<crate::AesSealer as crate::Sealer>::seal` is `<micro::AesSealer as micro::Sealer>::seal`.
///
/// And each crate two packages of the build share the name of, with its identity
/// (`rcbom_facts::alias`): the compiler prints two crates of one name alike. Where this
/// compilation sees one crate of the name, every `name::` at the start of a path is that one.
/// Where it sees several, the one is told by the crates the path names, which `seen` gives
/// (the item's, its impl's type and trait, its generic arguments): the only one of the name
/// among them. A path that names two of them is left as the compiler printed it, and the facts
/// say so (`unaliased`).
pub(crate) fn local_crate_name(
    tcx: TyCtxt<'_>,
    p: String,
    seen: &dyn Fn() -> Vec<rustc_span::def_id::CrateNum>,
) -> String {
    let local = rustc_span::def_id::LOCAL_CRATE;
    let p = identities(tcx, p, seen, false);
    let name = crate_name(tcx, local);
    let mut out = String::with_capacity(p.len());
    let mut rest = p.as_str();
    while let Some(i) = rest.find("crate::") {
        let boundary = rest[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        out.push_str(&rest[..i]);
        out.push_str(if boundary { name.as_str() } else { "crate" });
        out.push_str("::");
        rest = &rest[i + "crate::".len()..];
    }
    out.push_str(rest);
    unraw(&out)
}
/// `p` with the identity of each crate two packages of the build share the name of
/// (`local_crate_name`). `local_named`: the crate being compiled is printed by its name in `p`
/// too, not `crate::`.
fn identities(
    tcx: TyCtxt<'_>,
    p: String,
    seen: &dyn Fn() -> Vec<rustc_span::def_id::CrateNum>,
    local_named: bool,
) -> String {
    let local = rustc_span::def_id::LOCAL_CRATE;
    with_dups(tcx, |dups| {
        let mut p = p;
        let mut named: Option<Vec<rustc_span::def_id::CrateNum>> = None;
        for (name, crates) in dups {
            if !rcbom_facts::names_bare(&p, name) {
                continue;
            }
            let of: Vec<&(rustc_span::def_id::CrateNum, String)> = crates
                .iter()
                .filter(|(c, _)| local_named || *c != local)
                .collect();
            // (the one name they are all written with: one crate, or compilations of one
            // package)
            fn one<'a>(of: &[&'a (rustc_span::def_id::CrateNum, String)]) -> Option<&'a String> {
                let first = &of.first()?.1;
                of.iter().all(|(_, a)| a == first).then_some(first)
            }
            let alias = match one(&of) {
                Some(a) => a,
                None => {
                    let named = named.get_or_insert_with(seen);
                    let of: Vec<_> = of
                        .iter()
                        .copied()
                        .filter(|(c, _)| named.contains(c))
                        .collect();
                    match one(&of) {
                        Some(a) => a,
                        None => {
                            let first = UNALIASED.with(|u| u.borrow_mut().insert(name.clone()));
                            if first && std::env::var_os("RCBOM_DEBUG_BARE").is_some() {
                                eprintln!(
                                    "rcbom-driver: `{name}` is {} crates of this path: {p}",
                                    of.len()
                                );
                            }
                            continue;
                        }
                    }
                }
            };
            p = with_identity(&p, name, alias);
        }
        p
    })
}
/// A name as the compiler's public interface prints it (`CrateDef::name`, `Instance::name`:
/// every crate by its name, the one being compiled too), with the identity of each crate two
/// packages of the build share the name of (`local_crate_name`).
pub(crate) fn printed(
    tcx: TyCtxt<'_>,
    p: String,
    seen: &dyn Fn() -> Vec<rustc_span::def_id::CrateNum>,
) -> String {
    identities(tcx, p, seen, true)
}
/// A type as the compiler prints it, where the facts have no path for it (a reference, a
/// closure, a function item: `&a::T`, `{closure@a::f::{closure#0}}`), with the identity of
/// each crate two packages of the build share the name of that the type names: the one of
/// that name among the crates in it (`crates_in`).
pub(crate) fn shown<'tcx>(tcx: TyCtxt<'tcx>, ty: rustc_middle::ty::Ty<'tcx>) -> String {
    printed(tcx, ty.to_string(), &|| crates_in(tcx, ty))
}
/// `printed`, of a function's name: the crates its path names are its definition's and its
/// arguments'.
pub(crate) fn printed_fn(tcx: TyCtxt<'_>, def: rustc_public::ty::FnDef, name: String) -> String {
    use rustc_public::CrateDef;
    let did = rustc_public::rustc_internal::internal(tcx, def.def_id());
    printed(tcx, name, &|| crates_of_def(tcx, did))
}
/// `p` with `alias` for the crate `name` wherever a path starts with it
/// (`rcbom_facts::names_bare`).
fn with_identity(p: &str, name: &str, alias: &str) -> String {
    let mut out = String::with_capacity(p.len() + 32);
    let mut from = 0;
    while let Some(i) = p[from..].find(name) {
        let at = from + i;
        let before = p[..at].chars().next_back();
        let after = &p[at + name.len()..];
        out.push_str(&p[from..at]);
        if !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ':')
            && (after.starts_with("::") || (after.is_empty() && at == 0))
        {
            out.push_str(alias);
        } else {
            out.push_str(name);
        }
        from = at + name.len();
    }
    out.push_str(&p[from..]);
    out
}
/// A path without raw-identifier prefixes: rustc prints rand's `gen` as `r#gen` when compiling
/// a crate of edition 2024, where it is a keyword, and as `gen` from rand's own crate; one
/// function, one path.
pub(super) fn unraw(p: &str) -> String {
    let b = p.as_bytes();
    let mut out = String::with_capacity(p.len());
    let mut i = 0;
    while i < b.len() {
        let starts = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if starts
            && b[i] == b'r'
            && b.get(i + 1) == Some(&b'#')
            && b.get(i + 2)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        {
            i += 2;
            continue;
        }
        let c = p[i..].chars().next().unwrap_or_default();
        out.push(c);
        i += c.len_utf8();
    }
    out
}
pub(super) fn owner_id_of(s: &Site) -> String {
    s.owner.id.clone()
}
pub(super) fn fn_owner(cx: &Cx<'_>, inst: &Instance) -> Owner {
    let did = rustc_internal::internal(cx.tcx, inst.def.def_id());
    Owner {
        kind: OwnerKind::Fn,
        name: instance_name(cx.tcx, inst),
        id: inst.mangled_name(),
        krate: crate_ref(cx.tcx, did),
        path: path_of(cx.tcx, did),
    }
}
pub(super) fn fn_owner_item(cx: &Cx<'_>, item: &rustc_public::CrateItem) -> Owner {
    let did = rustc_internal::internal(cx.tcx, item.def_id());
    Owner {
        kind: OwnerKind::Fn,
        name: path_of(cx.tcx, did),
        id: def_hash(cx.tcx, did),
        krate: crate_ref(cx.tcx, did),
        path: path_of(cx.tcx, did),
    }
}
/// The def-path hash as 32 hex digits; the first 16 are the crate's `StableCrateId`.
pub(crate) fn def_hash(tcx: TyCtxt<'_>, did: rustc_span::def_id::DefId) -> String {
    let (a, b) = tcx.def_path_hash(did).0.split();
    format!("{:016x}{:016x}", a.as_u64(), b.as_u64())
}
/// A span as the macro whose code it is in wrote it.
///
/// A token a declared macro takes as it is (`$f:tt`) keeps the span the source gave it where
/// the macro first uses it. Used at a second place, in the macro's own code (`self.0.$op(..)`
/// in two methods it writes) or in that of a macro it is handed on to (`first!(compute)`, of a
/// macro whose code is `last!($f)`, whose own is `$f(data)`), it has for the compiler the place
/// of that metavariable and still the context it came with (`rustc_expand`'s
/// `maybe_use_metavar_location`): code at a position in a macro's definition that no expansion
/// is recorded for, and the same span for every invocation that brings a token to that place.
/// The compiler's table of metavariable spans says the span is such a place, and has the first
/// expansion that brought a token there.
///
/// Which expansion wrote this one there is the one, among those the code `around` it is in
/// (the call whose callee it is, the statement it is in: their other tokens are the macro's),
/// whose macro's definition holds the place. With nothing around it to say (the token is all
/// of the statement, or a procedural macro gave the statement the token's span), it is the
/// table's where every expansion of that macro in the crate comes from one invocation in the
/// source; from several, the compiler does not record which, and the span is left as it is:
/// a position in the macro's code, in no expansion.
///
/// The table is of the crate being compiled. Code of another crate that is compiled here (a
/// generic function's) has such a span as that crate's compilation left it and no entry:
/// aead-stream 0.6.0's `impl_stream_object!` writes `self.stream.$op(..)` in two
/// methods, and the second `$op` is where the call of `encrypt` is for every crate that
/// encrypts a last message. The place is known without the table by what it reads, a
/// metavariable (`$op`: no other code of a macro's definition is a `$` and a name, `$crate`
/// apart), in a context that is not the expansion's whose macro holds it.
pub(crate) fn written(span: rustc_span::Span, around: rustc_span::Span) -> rustc_span::Span {
    let var = rustc_span::with_metavar_spans(|m| m.get(span))
        .filter(|v| (v.lo(), v.hi()) == (span.lo(), span.hi()) && v.ctxt() != span.ctxt());
    // (a token the code around it came with is no handed one: the macro's code has its
    // expansion's context, a handed token the context of where it was written)
    if var.is_none() && span.ctxt() == around.ctxt() {
        return span;
    }
    // (an expansion is invoked in the source or in an expansion made before it: the way out
    // ends)
    let mut at = around;
    while at.from_expansion() {
        let expn = at.ctxt().outer_expn_data();
        if !expn.def_site.is_dummy()
            && expn.def_site.lo() <= span.lo()
            && span.hi() <= expn.def_site.hi()
        {
            return if var.is_some() || (at.ctxt() != span.ctxt() && metavariable(span)) {
                span.with_ctxt(at.ctxt())
            } else {
                span
            };
        }
        at = expn.call_site;
    }
    let Some(var) = var else {
        return span;
    };
    let expn = var.ctxt().outer_expn_data();
    let def = (expn.def_site.lo(), expn.def_site.hi());
    let from = source_invocation(expn);
    thread_local! {
        static SOLE: std::cell::OnceCell<HashMap<Extent, Option<Extent>>> =
            const { std::cell::OnceCell::new() };
    }
    let sole = SOLE.with(|s| s.get_or_init(sole_invocations).get(&def).copied().flatten());
    if sole == Some(from) { var } else { span }
}
/// Whether the source at a span reads as a metavariable of a declared macro, whole.
fn metavariable(span: rustc_span::Span) -> bool {
    rustc_middle::ty::tls::with(|tcx| tcx.sess.source_map().span_to_snippet(span).ok())
        .and_then(|t| t.strip_prefix('$').map(str::to_string))
        .is_some_and(|n| {
            n != "crate"
                && n.chars()
                    .next()
                    .is_some_and(|c| c == '_' || c.is_alphabetic())
                && n.chars().all(|c| c == '_' || c.is_alphanumeric())
        })
}
/// From where to where, in the compiler's positions.
type Extent = (rustc_span::BytePos, rustc_span::BytePos);
/// The invocation in the source an expansion comes from: its own, or that of the outermost
/// expansion it is in.
fn source_invocation(mut expn: rustc_span::hygiene::ExpnData) -> Extent {
    while expn.call_site.from_expansion() {
        expn = expn.call_site.ctxt().outer_expn_data();
    }
    (expn.call_site.lo(), expn.call_site.hi())
}
/// For each function-like macro the crate expands, by where it is defined: the one invocation
/// in the source all its expansions come from, or none where they come from several.
fn sole_invocations() -> HashMap<Extent, Option<Extent>> {
    use rustc_span::hygiene::{ExpnKind, LocalExpnId, MacroKind as K};
    let mut out: HashMap<Extent, Option<Extent>> = HashMap::new();
    for i in 1..local_expansions() {
        let expn = LocalExpnId::from_u32(i as u32).expn_data();
        if !matches!(expn.kind, ExpnKind::Macro(K::Bang, _)) {
            continue;
        }
        let def = (expn.def_site.lo(), expn.def_site.hi());
        let from = source_invocation(expn);
        out.entry(def)
            .and_modify(|have| *have = have.filter(|h| *h == from))
            .or_insert(Some(from));
    }
    out
}
/// How many expansions the crate has, the root with them. The compiler has no list of them to
/// give but the one it prints, a line for each (`crate0::{{expn7}}: parent: ..`): they are
/// counted there, and read by number.
fn local_expansions() -> usize {
    let listed = rustc_span::hygiene::debug_hygiene_data(false);
    // (the root is the first: a list that reads otherwise is not the one this was written for)
    assert!(
        listed.starts_with("Expansions:\ncrate0::{{expn0}}: "),
        "the compiler's list of expansions does not read as rcbom-driver expects"
    );
    listed
        .lines()
        .filter(|l| l.starts_with("crate0::{{expn"))
        .count()
}
/// The source text of a span on one line outside macros: what an occurrence names.
pub(crate) fn span_text(tcx: TyCtxt<'_>, span: rustc_span::Span) -> Option<String> {
    let span = written(span, span);
    if span.from_expansion() {
        return None;
    }
    let t = tcx.sess.source_map().span_to_snippet(span).ok()?;
    (!t.is_empty() && !t.contains('\n') && t.chars().count() <= 120).then_some(t)
}
/// The source line of a span's position (`locate`: the outermost macro call site for code
/// from a macro), trimmed.
/// Of a line too long to carry, the text around the position (`rcbom_facts::site_line`): a
/// generated table may be one line of megabytes holding a call every hundred bytes
/// (libsecp256k1's precomputed points, 49,152 calls on a line of 4.7 MB), and each site would
/// carry the line.
pub(crate) fn line_text(tcx: TyCtxt<'_>, span: rustc_span::Span) -> Option<String> {
    let span = written(span, span);
    let at = if span.from_expansion() {
        span.source_callsite()
    } else {
        span
    };
    let sm = tcx.sess.source_map();
    let whole = line_span(sm, at.lo())?;
    let offset = (at.lo() - whole.lo()).0 as usize;
    // (a `\r` before the line end is not of the line)
    if (whole.hi() - whole.lo()).0 as usize <= rcbom_facts::MAX_LINE_TEXT + 1 {
        return rcbom_facts::site_line(&sm.span_to_snippet(whole).ok()?, offset);
    }
    // a longer line is read once for the sites on it, which come one after the other
    thread_local! {
        static LONG: std::cell::RefCell<Option<(rustc_span::BytePos, std::rc::Rc<str>)>> =
            const { std::cell::RefCell::new(None) };
    }
    let line = LONG.with(|held| {
        let mut held = held.borrow_mut();
        if held.as_ref().is_none_or(|(lo, _)| *lo != whole.lo()) {
            *held = Some((whole.lo(), sm.span_to_snippet(whole).ok()?.into()));
        }
        held.as_ref().map(|(_, line)| line.clone())
    })?;
    rcbom_facts::site_line(&line, offset)
}
/// The source line holding `pos`, without its line end, as a span: its bounds are read from the
/// file's line table, and no text is (the source map's own `span_extend_to_line` copies the
/// file from the position on to find them).
fn line_span(
    sm: &rustc_span::source_map::SourceMap,
    pos: rustc_span::BytePos,
) -> Option<rustc_span::Span> {
    let file = sm.lookup_source_file(pos);
    let bounds = file.line_bounds(file.lookup_line(file.relative_position(pos))?);
    let ends = bounds.end > bounds.start
        && sm
            .span_to_snippet(rustc_span::Span::with_root_ctxt(
                bounds.end - rustc_span::BytePos(1),
                bounds.end,
            ))
            .is_ok_and(|c| c == "\n");
    let end = if ends {
        bounds.end - rustc_span::BytePos(1)
    } else {
        bounds.end
    };
    Some(rustc_span::Span::with_root_ctxt(bounds.start, end))
}
/// The line and the column (from 1, in characters) of a position, from the file's line table:
/// what `SourceMap::span_to_location_info` gives, which also computes a display width by
/// reading the line up to the position, every time.
fn line_col(sm: &rustc_span::source_map::SourceMap, pos: rustc_span::BytePos) -> (usize, usize) {
    use rustc_span::Pos;
    let file = sm.lookup_source_file(pos);
    let at = file.relative_position(pos);
    let line = file.lookup_line(at);
    let start = line.map_or(rustc_span::RelativeBytePos::from_u32(0), |l| {
        file.lines()[l]
    });
    // (a character of several bytes counts once: the bytes between, less the extra ones)
    let wide = &file.multibyte_chars;
    let between =
        &wide[wide.partition_point(|m| m.pos < start)..wide.partition_point(|m| m.pos < at)];
    let extra: usize = between.iter().map(|m| usize::from(m.bytes) - 1).sum();
    let col = at.to_usize() - start.to_usize() - extra + 1;
    (line.map_or(0, |l| l + 1), col)
}
/// For a function a derive generated (its definition is in the derive's expansion), a span of
/// that expansion to cite its code at: the derive's (`locate` then tags it `[derive ..]`).
pub(crate) fn derive_site(
    tcx: TyCtxt<'_>,
    did: rustc_span::def_id::DefId,
) -> Option<rustc_span::Span> {
    use rustc_span::hygiene::{ExpnKind, MacroKind as K};
    let ds = tcx.def_span(did);
    if !ds.from_expansion() {
        return None;
    }
    let mut expn = ds.ctxt().outer_expn_data();
    while expn.call_site.from_expansion() {
        expn = expn.call_site.ctxt().outer_expn_data();
    }
    matches!(expn.kind, ExpnKind::Macro(K::Derive, _)).then_some(ds)
}
/// Source position of a span; code from a macro is attributed to the outermost call site in
/// the user's source, with the position inside the macro kept as `Expansion`.
pub(crate) fn locate(tcx: TyCtxt<'_>, span: rustc_span::Span) -> (Loc, Option<Expansion>) {
    let span = written(span, span);
    if span.from_expansion() {
        let call = span.source_callsite();
        // the outermost expansion is the one whose call site is in the user's source:
        // `vec![..]` inside `hash_all!(..)` is reported as `hash_all!`
        let mut expn = span.ctxt().outer_expn_data();
        while expn.call_site.from_expansion() {
            expn = expn.call_site.ctxt().outer_expn_data();
        }
        use rustc_span::hygiene::{ExpnKind, MacroKind as K};
        let (kind, macro_name) = match expn.kind {
            ExpnKind::Macro(K::Bang, name) => (MacroKind::Bang, name.to_string()),
            // code a derive or an attribute generates is attributed to that attribute
            ExpnKind::Macro(K::Derive, name) => (MacroKind::Derive, name.to_string()),
            ExpnKind::Macro(K::Attr, name) => (MacroKind::Attr, name.to_string()),
            // desugarings (`?`, `for`, `async`): the call site is ordinary code
            _ => (MacroKind::Desugaring, String::new()),
        };
        let exp = Expansion {
            kind,
            macro_name,
            def_site: raw_loc(tcx, span),
            steps: expansion_steps(tcx, span),
            text: span_head(tcx, span, 120),
            mark: span_mark(tcx, span),
        };
        (raw_loc(tcx, call), Some(exp))
    } else {
        (raw_loc(tcx, span), None)
    }
}
/// The span of the path naming item `did`, where the compiler ran it from an earlier writing of
/// a macro's fragment (`rcbom_facts::fragment_path`): from the fragment's writing the path
/// starts with. Any other span as it is.
pub(crate) fn named_span(
    tcx: TyCtxt<'_>,
    span: rustc_span::Span,
    did: rustc_span::def_id::DefId,
) -> rustc_span::Span {
    let span = written(span, span);
    if !span.from_expansion() {
        return span;
    }
    let Some(name) = tcx.opt_item_name(did) else {
        return span;
    };
    let Ok(text) = tcx.sess.source_map().span_to_snippet(span) else {
        return span;
    };
    match rcbom_facts::fragment_path(&text, name.as_str()) {
        Some(at) => span.with_lo(span.lo() + rustc_span::BytePos(at as u32)),
        None => span,
    }
}
/// Where a piece of code is, for a place no name in the text holds (a coercion): the code
/// itself, or for a macro's code the invocation in the source that writes it (`locate`'s
/// position), with how it starts there and the fingerprint of its line at its column.
pub(crate) fn place(tcx: TyCtxt<'_>, span: rustc_span::Span) -> crate::Place {
    let span = written(span, span);
    let s = if span.from_expansion() {
        span.source_callsite()
    } else {
        span
    };
    (raw_loc(tcx, s), span_head(tcx, s, 120), span_mark(tcx, s))
}
/// The start of a span's source text where it is written (inside a macro's definition, for a
/// macro's code): its first line, to `max` characters.
pub(crate) fn span_head(tcx: TyCtxt<'_>, span: rustc_span::Span, max: usize) -> Option<String> {
    let t = tcx.sess.source_map().span_to_snippet(span).ok()?;
    let h: String = t.lines().next()?.chars().take(max).collect();
    (!h.trim().is_empty()).then_some(h)
}
/// The fingerprint of a span's start in its source line, where it is written
/// (`rcbom_facts::line_mark`).
pub(crate) fn span_mark(tcx: TyCtxt<'_>, span: rustc_span::Span) -> Option<String> {
    if span.is_dummy() {
        return None;
    }
    let sm = tcx.sess.source_map();
    let line = sm.span_to_snippet(line_span(sm, span.lo())?).ok()?;
    let (_, col) = line_col(sm, span.lo());
    Some(rcbom_facts::line_mark(&line, col.saturating_sub(1)))
}
/// Every expansion a span is in, innermost first, as the compiler records them.
fn expansion_steps(tcx: TyCtxt<'_>, span: rustc_span::Span) -> Vec<rcbom_facts::ExpansionStep> {
    let span = written(span, span);
    if !span.from_expansion() {
        return Vec::new();
    }
    steps_from(tcx, span.ctxt().outer_expn_data())
}
/// An expansion and those it is in, innermost first: all of them. A macro that invokes itself
/// once for each token it is handed (async-stream 0.2's `dispatch!`, which counts the `!` of
/// a `try_stream!` body to pick the procedural macro that rewrites it) is as many expansions
/// deep as the crate's recursion limit lets it be, 256 in base58-monero 0.2.1; a record cut
/// short of the invocation in the source names no position the occurrence is cited at.
fn steps_from(
    tcx: TyCtxt<'_>,
    first: rustc_span::hygiene::ExpnData,
) -> Vec<rcbom_facts::ExpansionStep> {
    use rcbom_facts::{Rewrite as R, StepKind};
    use rustc_span::hygiene::{DesugaringKind as D, ExpnKind, MacroKind as K};
    let mut out = Vec::new();
    let mut next = Some(first);
    while let Some(expn) = next.take() {
        let (kind, name) = match expn.kind {
            ExpnKind::Root => break,
            ExpnKind::Macro(K::Bang, name) => (StepKind::Bang, name.to_string()),
            ExpnKind::Macro(K::Attr, name) => (StepKind::Attr, name.to_string()),
            ExpnKind::Macro(K::Derive, name) => (StepKind::Derive, name.to_string()),
            ExpnKind::AstPass(_) => (StepKind::Pass, String::new()),
            // (no arm for the rest: a rewrite a later toolchain adds does not build here)
            ExpnKind::Desugaring(d) => (
                StepKind::Rewrite(match d {
                    D::QuestionMark => R::QuestionMark,
                    D::TryBlock => R::TryBlock,
                    D::YeetExpr => R::Yeet,
                    D::OpaqueTy => R::OpaqueTy,
                    D::Async => R::Async,
                    D::Await => R::Await,
                    D::ForLoop => R::ForLoop,
                    D::WhileLoop => R::WhileLoop,
                    D::BoundModifier => R::BoundModifier,
                    D::Contract => R::Contract,
                    D::PatTyRange => R::PatTyRange,
                    D::FormatLiteral { .. } => R::FormatLiteral,
                    D::RangeExpr => R::RangeExpr,
                }),
                String::new(),
            ),
        };
        out.push(rcbom_facts::ExpansionStep {
            kind,
            name,
            call: raw_loc(tcx, expn.call_site),
            def: raw_loc(tcx, expn.def_site),
            mark: span_mark(tcx, expn.call_site),
        });
        if expn.call_site.from_expansion() {
            next = Some(expn.call_site.ctxt().outer_expn_data());
        }
    }
    out
}
/// An invocation of a function-like macro that holds what a procedural one may have been
/// handed.
pub(crate) struct Handed {
    /// The expansions the invocation is in, innermost first: what it holds is in the same.
    within: Vec<rcbom_facts::ExpansionStep>,
    /// The invocation, then each its macro's code leads to, to the procedural macro's
    /// (`Site::input_of`).
    steps: Vec<rcbom_facts::ExpansionStep>,
    /// The furthest end of the invocations of the file that start no later (`Inputs`).
    far: (usize, usize),
}
/// The invocations that hold what a procedural function-like macro may have been handed, by
/// the file each is in, in the order they start.
pub(crate) struct Inputs(HashMap<String, Vec<Handed>>);

/// The invocations of procedural function-like macros (`pm::hashed!("text")`), each as the
/// compiler records its expansion, and those of the declared macros whose code invokes one
/// (`via!("text")`, of `macro_rules! via { ($t:tt) => { pm::hashed!($t) } }`). The code a
/// procedural macro writes has the spans the macro gives it, and where that is the span of a
/// token it was handed, nothing of the code says a macro wrote it: the token is the source's,
/// or the declared macro's whose code hands it on. What the macro was handed is in its
/// invocation, or in the one whose macro invokes it, and a site there says which invocation
/// that is (`Site::input_of`).
///
/// A procedural macro is one of a crate the build loads for its macros only.
pub(crate) fn procedural_inputs(tcx: TyCtxt<'_>) -> Inputs {
    use rustc_span::hygiene::{ExpnKind, LocalExpnId, MacroKind as K};
    let n = local_expansions();
    let data = |i: usize| LocalExpnId::from_u32(i as u32).expn_data();
    let sm = tcx.sess.source_map();
    // An invocation is named where the source reads as it: the macro's path as the compiler
    // has it, then `!`. One a procedural macro wrote has the span that macro gave it (its own
    // invocation's, `define_derive_deftly!` for the `derive_deftly_engine!` its template
    // invokes; a token's), and no text.
    let reads = |expn: &rustc_span::hygiene::ExpnData| {
        let ExpnKind::Macro(K::Bang, name) = expn.kind else {
            return false;
        };
        let call = expn.call_site;
        // (no more of the invocation than may hold the path: it may be a file long; a cut
        // inside a character is no text, and one of four in a row is not)
        let len = (call.hi() - call.lo()).0;
        let want = name.as_str().len() as u32 + 16;
        let Some(text) = (0..4).find_map(|more| {
            let end = call.lo() + rustc_span::BytePos(len.min(want + more));
            sm.span_to_snippet(call.with_hi(end)).ok()
        }) else {
            return false;
        };
        let mut text = text.chars().filter(|c| !c.is_whitespace());
        name.as_str()
            .chars()
            .filter(|c| !c.is_whitespace())
            .all(|c| text.next() == Some(c))
            && text.next() == Some('!')
    };
    // for each invocation of a function-like macro, the nearest procedural one it leads to:
    // how many invocations on, and which (itself, for a procedural macro's)
    let mut nearest: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    for i in 1..n {
        let expn = data(i);
        if !matches!(expn.kind, ExpnKind::Macro(K::Bang, _))
            || expn.call_site.is_dummy()
            || !expn
                .macro_def_id
                .is_some_and(|d| !d.is_local() && tcx.crate_dep_kind(d.krate).macros_only())
            || !reads(&expn)
        {
            continue;
        }
        let (mut at, mut k) = (i, 0);
        loop {
            if nearest.get(&at).is_some_and(|&(have, _)| have <= k) {
                break;
            }
            nearest.insert(at, (k, i));
            let call = data(at).call_site;
            let Some(up) = call
                .from_expansion()
                .then(|| call.ctxt().outer_expn().as_local())
                .flatten()
                .filter(|up| reads(&up.expn_data()))
            else {
                break;
            };
            at = up.as_u32() as usize;
            k += 1;
        }
    }
    let mut by_file: HashMap<String, Vec<Handed>> = HashMap::new();
    for (_, (k, i)) in nearest {
        // (innermost first: the procedural macro's, then each invocation it is in)
        let chain = steps_from(tcx, data(i));
        if chain.len() <= k {
            continue;
        }
        // (a macro that invokes itself in its own code, tokio's `select!` once for each
        // branch: the invocation that is not in its own code stands for them all, the code
        // of the others being in the definition it names)
        let mut steps: Vec<rcbom_facts::ExpansionStep> = Vec::new();
        for (j, s) in chain[..=k].iter().enumerate().rev() {
            let again = j > 0
                && j < k
                && (s.kind, &s.name, &s.def)
                    == (chain[j + 1].kind, &chain[j + 1].name, &chain[j + 1].def);
            if !again {
                steps.push(s.clone());
            }
        }
        let call = &chain[k].call;
        by_file.entry(call.file.clone()).or_default().push(Handed {
            within: chain[k + 1..].to_vec(),
            steps,
            far: (call.end_line, call.end_col),
        });
    }
    for list in by_file.values_mut() {
        list.sort_by(|a, b| {
            let (a, b) = (&a.steps[0].call, &b.steps[0].call);
            (a.line, a.col, b.end_line, b.end_col).cmp(&(b.line, b.col, a.end_line, a.end_col))
        });
        let mut far = (0, 0);
        for h in list.iter_mut() {
            far = far.max(h.far);
            h.far = far;
        }
    }
    Inputs(by_file)
}
impl Inputs {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// The invocation that holds a position written at `at`, in the expansions `within`
    /// (those of the macro whose code it is in; none for the source's): the innermost.
    pub(crate) fn input_of(
        &self,
        at: &Loc,
        within: &[rcbom_facts::ExpansionStep],
    ) -> Vec<rcbom_facts::ExpansionStep> {
        let Some(list) = self.0.get(&at.file) else {
            return Vec::new();
        };
        let here = (at.line, at.col);
        let starts_by = list.partition_point(|h| {
            let c = &h.steps[0].call;
            (c.line, c.col) <= here
        });
        // (the latest to start that holds it is the innermost; none before one whose furthest
        // end so far is not past the position)
        for h in list[..starts_by].iter().rev() {
            if h.far <= here {
                break;
            }
            let c = &h.steps[0].call;
            if here < (c.end_line, c.end_col) && h.within == within {
                return h.steps.clone();
            }
        }
        Vec::new()
    }
}
/// The expansion that defines an item, as the compiler records it; the root's for one the
/// source writes. Of another crate's items, the metadata keeps it for modules, types, traits
/// and impls only: an item in one of those a macro defines is that macro's. One in none of
/// those (a free function a macro writes, `implement_aead!(aes128_seal, ..)`: its name is the
/// invocation's, and reads as the source's) is the macro's whose expansion its header is
/// written in.
fn defining_expansion(
    tcx: TyCtxt<'_>,
    did: rustc_span::def_id::DefId,
) -> rustc_span::hygiene::ExpnId {
    use rustc_hir::def::DefKind as K;
    let root = rustc_span::hygiene::ExpnId::root();
    if did.is_local() {
        return tcx.expn_that_defined(did);
    }
    let mut d = did;
    while !d.is_crate_root() {
        if matches!(
            tcx.def_kind(d),
            K::Mod | K::Struct | K::Union | K::Enum | K::Trait | K::Impl { .. }
        ) {
            let e = tcx.expn_that_defined(d);
            if e != root {
                return e;
            }
        }
        match tcx.opt_parent(d) {
            Some(p) => d = p,
            None => break,
        }
    }
    // (past what the compiler rewrites, an `async fn`'s body: the macro such code is in)
    let mut own = tcx.def_span(did).ctxt().outer_expn();
    while own != root
        && !matches!(
            own.expn_data().kind,
            rustc_span::hygiene::ExpnKind::Macro(..)
        )
    {
        own = own.expn_data().call_site.ctxt().outer_expn();
    }
    own
}
/// Where the source names an item: its identifier; for a closure or an `async` block, where it
/// is written. An item a macro defines is so whatever spans its tokens have (a procedural macro
/// gives its code the spans of what it was made from: `#[async_trait]`'s `async move { .. }`
/// block has the span of the `async` of the `async fn` it rewrites; a `macro_rules!` writing
/// `fn $name() { .. }` has the invocation's `$name`): with the expansions that define it, as
/// the compiler records them of the definition.
pub(crate) fn item_at(
    tcx: TyCtxt<'_>,
    did: rustc_span::def_id::DefId,
    body: Option<rustc_span::Span>,
) -> Option<rcbom_facts::ItemAt> {
    let ident = tcx.def_ident_span(did);
    let span = ident.unwrap_or_else(|| tcx.def_span(did));
    if span.is_dummy() {
        return None;
    }
    let (name, mut expansion) = locate(tcx, span);
    let defined = defining_expansion(tcx, did);
    if expansion.is_none() && defined != rustc_span::hygiene::ExpnId::root() {
        let steps = steps_from(tcx, defined.expn_data());
        // (a module an invocation declares out of line, `cfg_rt! { mod task; }`, is defined
        // in that expansion with all its file holds, and the macro writes none of it: an item
        // named in another file than the expansions' invocations and definitions is the
        // source's, as its file writes it)
        let file = raw_loc(tcx, span).file;
        let written = steps
            .iter()
            .any(|s| s.call.file == file || s.def.file == file);
        if let Some(last) = steps.last().filter(|_| written) {
            let kind = match last.kind {
                rcbom_facts::StepKind::Bang => MacroKind::Bang,
                rcbom_facts::StepKind::Derive => MacroKind::Derive,
                rcbom_facts::StepKind::Attr => MacroKind::Attr,
                rcbom_facts::StepKind::Rewrite(_) | rcbom_facts::StepKind::Pass => {
                    MacroKind::Desugaring
                }
            };
            expansion = Some(Expansion {
                kind,
                macro_name: last.name.clone(),
                def_site: raw_loc(tcx, span),
                steps,
                text: span_head(tcx, span, 120),
                mark: span_mark(tcx, span),
            });
        }
    }
    // (the item whole, for one the source writes: its body's span, or for one of this crate,
    // its source's)
    let body = body
        .or_else(|| did.as_local().map(|l| tcx.source_span(l)))
        .filter(|b| expansion.is_none() && !b.is_dummy() && !b.from_expansion())
        .map(|b| raw_loc(tcx, b));
    // (an item with no identifier: how it starts and its line's fingerprint say where it is)
    let read = ident.is_none() && expansion.is_none();
    (name.line != 0).then_some(rcbom_facts::ItemAt {
        text: span_head(tcx, span, 120).filter(|_| read),
        mark: span_mark(tcx, span).filter(|_| read),
        name,
        expansion,
        body,
    })
}
pub(super) fn raw_loc(tcx: TyCtxt<'_>, span: rustc_span::Span) -> Loc {
    // no position at all (a call the compiler generated, in the standard library's MIR): not
    // the first line of whatever file is first in the source map
    if span.is_dummy() {
        return Loc {
            file: String::new(),
            line: 0,
            col: 0,
            end_line: 0,
            end_col: 0,
        };
    }
    let sm = tcx.sess.source_map();
    let (line, col) = line_col(sm, span.lo());
    let (end_line, end_col) = line_col(sm, span.hi());
    // (the file's name by the file itself: `span_to_filename` looks the position's column up)
    let mut file = sm
        .lookup_source_file(span.lo())
        .name
        .prefer_local_unconditionally()
        .to_string();
    // The standard library's sources by rustc's own name for them (`/rustc/<commit>/library/..`,
    // as in its panic messages), not by where rust-src is installed on this machine, so that
    // the CBOM is the same on every machine and names no local directory. rustc itself maps
    // that name to the installed rust-src when it reads a crate's metadata, and keeps only the
    // local path.
    let rust_src = tcx.sess.opts.sysroot.path().join("lib/rustlib/src/rust");
    if let Ok(rest) = Path::new(&file).strip_prefix(&rust_src)
        && let Some(base) = virtual_rust_src(tcx)
    {
        file = format!("{base}/{}", rest.display());
    }
    Loc {
        file,
        line,
        col,
        end_line,
        end_col,
    }
}
/// `/rustc/<commit>`, the directory rustc names the standard library's sources by, from the
/// toolchain's own `rustc -vV`; asked once, when first needed.
pub(super) fn virtual_rust_src(tcx: TyCtxt<'_>) -> Option<&'static str> {
    static BASE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    BASE.get_or_init(|| {
        let rustc = tcx.sess.opts.sysroot.path().join("bin").join("rustc");
        let out = std::process::Command::new(rustc).arg("-vV").output().ok()?;
        let text = String::from_utf8(out.stdout).ok()?;
        let hash = text
            .lines()
            .find_map(|l| l.strip_prefix("commit-hash: "))?
            .trim();
        (hash != "unknown").then(|| format!("/rustc/{hash}"))
    })
    .as_deref()
}
pub(crate) fn locate_stable(tcx: TyCtxt<'_>, span: Span) -> (Loc, Option<Expansion>) {
    locate(tcx, rustc_internal::internal(tcx, span))
}
pub(crate) fn ty_tree(tcx: TyCtxt<'_>, ty: &Ty, depth: usize) -> TyTree {
    if depth > 16 {
        return TyTree::Other("…".into());
    }
    match ty.kind_of() {
        TyKind::RigidTy(r) => match r {
            RigidTy::Adt(def, args) => {
                let did = rustc_internal::internal(tcx, def.def_id());
                TyTree::Adt {
                    krate: crate_ref(tcx, did),
                    path: path_of(tcx, did),
                    args: arg_trees(tcx, &args.0, depth + 1),
                }
            }
            RigidTy::Ref(_, t, _) | RigidTy::RawPtr(t, _) => {
                TyTree::Ref(Box::new(ty_tree(tcx, &t, depth + 1)))
            }
            RigidTy::Slice(t) => TyTree::Slice(Box::new(ty_tree(tcx, &t, depth + 1))),
            RigidTy::Array(t, n) => TyTree::Array(
                Box::new(ty_tree(tcx, &t, depth + 1)),
                n.eval_target_usize().ok(),
            ),
            RigidTy::Tuple(ts) => {
                TyTree::Tuple(ts.iter().map(|t| ty_tree(tcx, t, depth + 1)).collect())
            }
            RigidTy::Dynamic(preds, _) => TyTree::Dyn(
                preds
                    .iter()
                    .filter_map(|p| match &p.value {
                        // (by its defining path, as coercions and call sites name traits:
                        // `sha2::digest::DynDigest` is `digest::digest::DynDigest`)
                        rustc_public::ty::ExistentialPredicate::Trait(t) => {
                            Some(path_of(tcx, rustc_internal::internal(tcx, t.def_id.0)))
                        }
                        _ => None,
                    })
                    .collect(),
            ),
            _ => TyTree::Other(format!("{ty}")),
        },
        TyKind::Param(p) => TyTree::Param(p.name),
        // `<Kdf as kdf::Kdf>::HashImpl`: a projection is not monomorphic either
        TyKind::Alias(..) => TyTree::Param(format!("{ty}")),
        _ => TyTree::Other(format!("{ty}")),
    }
}
pub(super) fn arg_trees(tcx: TyCtxt<'_>, args: &[GenericArgKind], depth: usize) -> Vec<TyTree> {
    args.iter()
        .filter_map(|a| match a {
            GenericArgKind::Type(t) => Some(ty_tree(tcx, t, depth)),
            GenericArgKind::Const(c) => Some(TyTree::Const(c.eval_target_usize().ok())),
            GenericArgKind::Lifetime(_) => None,
        })
        .collect()
}
/// Splits a method's generic arguments into the type it belongs to and its own arguments:
/// `Self` of a trait method, or the instantiated self type of an inherent impl.
pub(super) fn split_self(
    tcx: TyCtxt<'_>,
    def: rustc_public::DefId,
    args: &rustc_public::ty::GenericArgs,
) -> (Option<TyTree>, Vec<TyTree>) {
    let did = rustc_internal::internal(tcx, def);
    if tcx.trait_of_assoc(did).is_some() {
        if let Some(GenericArgKind::Type(t)) = args.0.first() {
            return (Some(ty_tree(tcx, t, 0)), arg_trees(tcx, &args.0[1..], 0));
        }
    } else if let Some(impl_id) = tcx.impl_of_assoc(did) {
        let n = tcx.generics_of(impl_id).count().min(args.0.len());
        let internal_args = rustc_internal::internal(tcx, args);
        let impl_args = tcx.mk_args(&internal_args[..n]);
        let self_ty = tcx.type_of(impl_id).instantiate(tcx, impl_args);
        let self_ty = tcx
            .normalize_erasing_regions(rustc_middle::ty::TypingEnv::fully_monomorphized(), self_ty);
        let self_ty: Ty = rustc_internal::stable(self_ty);
        return (
            Some(ty_tree(tcx, &self_ty, 0)),
            arg_trees(tcx, &args.0[n..], 0),
        );
    }
    (None, arg_trees(tcx, &args.0, 0))
}
/// The struct or enum a resolved function is a function of: the self type of its impl with
/// the instance's arguments (`SipHasher13` for `<SipHasher13 as Hasher>::write`), `Self` of a
/// trait's own method.
pub(crate) fn self_tree<'tcx>(
    tcx: TyCtxt<'tcx>,
    did: rustc_span::def_id::DefId,
    args: rustc_middle::ty::GenericArgsRef<'tcx>,
) -> Option<TyTree> {
    use rustc_middle::ty::TypeVisitableExt;
    let ty = if tcx.trait_of_assoc(did).is_some() {
        args.first()?.as_type()?
    } else {
        let impl_id = tcx.impl_of_assoc(did)?;
        let n = tcx.generics_of(impl_id).count().min(args.len());
        let impl_args = tcx.mk_args(&args[..n]);
        let ty = tcx.type_of(impl_id).instantiate(tcx, impl_args);
        if impl_args.has_non_region_param() || impl_args.has_aliases() {
            ty.skip_norm_wip()
        } else {
            tcx.normalize_erasing_regions(rustc_middle::ty::TypingEnv::fully_monomorphized(), ty)
        }
    };
    if !matches!(ty.kind(), rustc_middle::ty::Adt(..)) {
        return None;
    }
    let ty: Ty = rustc_internal::stable(ty);
    Some(ty_tree(tcx, &ty, 0))
}
/// The value of an integer constant argument (`2048`, `1_000`); `None` for anything else.
pub(crate) fn const_int(op: &Operand) -> Option<i128> {
    let Operand::Constant(c) = op else {
        return None;
    };
    let ConstantKind::Allocated(a) = c.const_.kind() else {
        return None;
    };
    match c.const_.ty().kind_of().rigid()? {
        RigidTy::Uint(_) => a.read_uint().ok().and_then(|v| i128::try_from(v).ok()),
        RigidTy::Int(_) => a.read_int().ok(),
        _ => None,
    }
}
pub(super) fn tree_mentions(t: &TyTree, cx: &Cx<'_>) -> bool {
    match t {
        TyTree::Adt { krate, args, .. } => {
            cx.kb_ref(krate) || args.iter().any(|a| tree_mentions(a, cx))
        }
        TyTree::Ref(t) | TyTree::Slice(t) | TyTree::Array(t, _) => tree_mentions(t, cx),
        TyTree::Tuple(ts) => ts.iter().any(|a| tree_mentions(a, cx)),
        _ => false,
    }
}
/// An ADT as coercions name it: its defining path with its type arguments (`app::W<app::A>`);
/// `None` for another type, or one still generic.
pub(crate) fn type_name<'tcx>(tcx: TyCtxt<'tcx>, ty: rustc_middle::ty::Ty<'tcx>) -> Option<String> {
    use rustc_middle::ty::TypeVisitableExt;
    match ty.kind() {
        rustc_middle::ty::Adt(adt, args) if !args.has_non_region_param() => {
            Some(match adt_args(tcx, args) {
                Some(a) => format!("{}<{a}>", path_of(tcx, adt.did())),
                None => path_of(tcx, adt.did()),
            })
        }
        _ => None,
    }
}
