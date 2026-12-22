//! What a walk says of the security advisories that match a package of the build
//! (`rcbom_facts::ADVISORIES_ENV`): whether the artifact's code reaches the functions an advisory
//! names, or any code of the package where it names none.
//!
//! The names are resolved as the compiler resolves them, in the version built: advisories write
//! the path a user would (`cookie::PrivateJar::add`, a re-export; `aes_gcm::AeadInPlace::
//! decrypt_in_place_detached`, a trait of another crate), which is seldom the defining one, and a
//! name compared as text would find nothing and pass for a function that is not reached.
//!
//! The answer `NotReached` is the one that must not be wrong. It is given only where the walk was
//! complete and none of these holds, each of which leaves the question open and is said:
//! only a trait object that nothing is seen to call holds the function; a constant's evaluation
//! runs it, so that its result is in the artifact; for a package as a whole, one of its macros
//! wrote code the artifact runs; for a library, its generic code calls a trait's method on a type
//! its users choose, or its public interface hands them the package's items. What the walk
//! follows for usage only (the insides of the algorithm crates, where it records no operation)
//! counts like the rest: that is where most advisories on cryptography point.

use super::*;
use rcbom_facts::{AdvisoryAnswer, Found};
use rustc_hir::def::{DefKind, Res};
use rustc_middle::{mir, ty};
use rustc_span::def_id::{CrateNum, DefId, LOCAL_CRATE};

/// One question of `ADVISORIES_ENV`.
struct Asked {
    lib: String,
    dir: String,
    path: String,
}

fn asked() -> Vec<Asked> {
    std::env::var(rcbom_facts::ADVISORIES_ENV)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut parts = l.split('\t');
            Some(Asked {
                lib: parts.next()?.to_string(),
                dir: parts.next()?.to_string(),
                path: parts.next()?.to_string(),
            })
        })
        .collect()
}

/// What a path names: the functions, and the items they are found under.
#[derive(Default)]
struct Named {
    /// Every instance of these.
    fns: HashSet<DefId>,
    /// These for one type (the second): a trait's default body, or a blanket impl's method,
    /// is one definition for all the types it runs for.
    of_type: HashSet<(DefId, DefId)>,
    /// Every function in these: modules, and the crate itself.
    under: HashSet<DefId>,
    /// The types and traits the functions belong to.
    owners: HashSet<DefId>,
}

impl Named {
    fn is_empty(&self) -> bool {
        self.fns.is_empty() && self.of_type.is_empty() && self.under.is_empty()
    }

    fn has(&self, tcx: TyCtxt<'_>, did: DefId, self_ty: impl FnOnce() -> Option<DefId>) -> bool {
        self.fns.contains(&did)
            || self.of_type.iter().any(|(f, _)| *f == did)
                // (a type that is not known: it may be this one)
                && self_ty().is_none_or(|t| self.of_type.contains(&(did, t)))
            || !self.under.is_empty() && within(tcx, did, &self.under)
    }
}

/// Is `did` one of `items`, or inside one (a function in a module, a closure in a function)?
fn within(tcx: TyCtxt<'_>, did: DefId, items: &HashSet<DefId>) -> bool {
    let mut cur = Some(did);
    while let Some(d) = cur {
        if items.contains(&d) {
            return true;
        }
        cur = tcx.opt_parent(d);
    }
    false
}

/// The struct, enum or union a type is, behind references.
fn adt_of(t: ty::Ty<'_>) -> Option<DefId> {
    t.peel_refs().ty_adt_def().map(|a| a.did())
}

/// The type an instance of a trait's or an impl's method runs for: none where it is no struct,
/// enum or union, or is not known.
fn self_type<'tcx>(
    tcx: TyCtxt<'tcx>,
    did: DefId,
    args: ty::GenericArgsRef<'tcx>,
) -> Option<ty::Ty<'tcx>> {
    // (a closure's arguments start with those of the function it is in)
    let did = tcx.typeck_root_def_id(did);
    if tcx.trait_of_assoc(did).is_some() {
        return args.types().next();
    }
    let i = tcx.trait_impl_of_assoc(did)?;
    let own = tcx.impl_trait_ref(i).skip_binder().self_ty();
    match own.kind() {
        ty::Param(p) => args.get(p.index as usize).and_then(|a| a.as_type()),
        _ => Some(own),
    }
}

/// The crate names, types and functions one segment after another leads to, from a crate's root.
fn resolve(tcx: TyCtxt<'_>, krate: CrateNum, path: &str) -> Named {
    // (`<`: an advisory may write a type with its arguments, `Foo<T>::bar`)
    let segments: Vec<&str> = path
        .split("::")
        .skip(1)
        .map(|s| s.split('<').next().unwrap_or(s))
        .filter(|s| !s.is_empty())
        .collect();
    let mut out = Named::default();
    let Some((last, before)) = segments.split_last() else {
        out.under.insert(krate.as_def_id());
        return out;
    };
    let children = |module: DefId, name: &str| -> Vec<Res<!>> {
        tcx.module_children(module)
            .iter()
            .filter(|c| c.ident.name.as_str() == name)
            .map(|c| c.res)
            .collect()
    };
    let (mut modules, mut types, mut traits) = (vec![krate.as_def_id()], Vec::new(), Vec::new());
    for s in before {
        let found: Vec<Res<!>> = modules.iter().flat_map(|m| children(*m, s)).collect();
        (modules, types, traits) = (Vec::new(), Vec::new(), Vec::new());
        for r in found {
            match r {
                Res::Def(DefKind::Mod, d) => modules.push(d),
                Res::Def(DefKind::Struct | DefKind::Enum | DefKind::Union, d) => types.push(d),
                Res::Def(DefKind::TyAlias, d) => {
                    types.extend(adt_of(tcx.type_of(d).skip_binder()));
                }
                Res::Def(DefKind::Trait, d) => traits.push(d),
                _ => {}
            }
        }
    }
    for t in types {
        method_of_type(tcx, krate, t, Some(last), &mut out);
    }
    for t in traits {
        method_of_trait(tcx, krate, t, Some(last), &mut out);
    }
    for r in modules.iter().flat_map(|m| children(*m, last)) {
        match r {
            Res::Def(DefKind::Fn, d) => {
                out.fns.insert(d);
            }
            Res::Def(DefKind::Mod, d) => {
                out.under.insert(d);
            }
            Res::Def(DefKind::Struct | DefKind::Enum | DefKind::Union, d) => {
                method_of_type(tcx, krate, d, None, &mut out);
            }
            Res::Def(DefKind::TyAlias, d) => {
                if let Some(d) = adt_of(tcx.type_of(d).skip_binder()) {
                    method_of_type(tcx, krate, d, None, &mut out);
                }
            }
            Res::Def(DefKind::Trait, d) => method_of_trait(tcx, krate, d, None, &mut out),
            _ => {}
        }
    }
    out
}

/// The method `name` of the type `adt`, or all its methods: its own, those of the traits the
/// package implements for it, with the default bodies it leaves to them, and those of a blanket
/// impl of a trait of its crate or of the traits' crates that may be for it.
fn method_of_type(
    tcx: TyCtxt<'_>,
    krate: CrateNum,
    adt: DefId,
    name: Option<&str>,
    out: &mut Named,
) {
    let named = |i: &&ty::AssocItem| i.is_fn() && name.is_none_or(|n| i.name().as_str() == n);
    let before = (out.fns.len(), out.of_type.len());
    let items = |c: DefId| {
        tcx.associated_items(c)
            .in_definition_order()
            .filter(named)
            .map(|i| i.def_id)
            .collect::<Vec<_>>()
    };
    for i in tcx.inherent_impls(adt) {
        out.fns.extend(items(*i));
    }
    let mut blanket = Vec::new();
    for &i in tcx.trait_impls_in_crate(krate) {
        let of = tcx.impl_trait_ref(i).skip_binder();
        match of.self_ty().peel_refs().kind() {
            ty::Adt(a, _) if a.did() == adt => {}
            ty::Param(_) => {
                blanket.push(i);
                continue;
            }
            _ => continue,
        }
        let own = items(i);
        out.fns.extend(own.iter().copied());
        // (what the impl leaves to the trait's default body)
        let implemented: HashSet<DefId> =
            own.iter().filter_map(|d| tcx.trait_item_of(*d)).collect();
        for d in items(of.def_id) {
            if !implemented.contains(&d) && tcx.defaultness(d).has_value() {
                out.of_type.insert((d, adt));
            }
        }
    }
    // a method the type has from a blanket impl alone (`sha2::Sha256::digest`, of `impl<D: ..>
    // Digest for D`): of this crate's and of the traits' its own crate names
    if (out.fns.len(), out.of_type.len()) == before && name.is_some() {
        let traits: Vec<DefId> = tcx
            .crates(())
            .iter()
            .flat_map(|c| tcx.traits(*c))
            .copied()
            .filter(|t| !items(*t).is_empty())
            .collect();
        for t in traits {
            blanket.extend(tcx.trait_impls_of(t).blanket_impls().iter().copied());
        }
        let ty = tcx.type_of(adt).instantiate_identity().skip_norm_wip();
        blanket.sort_by_key(|d| tcx.def_path_hash(*d));
        blanket.dedup();
        for i in blanket {
            let of = tcx.impl_trait_ref(i).skip_binder();
            if !items(of.def_id).is_empty() && may_hold(tcx, adt, ty, of.def_id) {
                let own = items(i);
                if own.is_empty() {
                    out.of_type
                        .extend(items(of.def_id).into_iter().map(|d| (d, adt)));
                } else {
                    out.of_type.extend(own.into_iter().map(|d| (d, adt)));
                }
            }
        }
    }
    if (out.fns.len(), out.of_type.len()) != before {
        out.owners.insert(adt);
    }
}

/// Does the type implement the trait, or may it for some of its type arguments?
fn may_hold<'tcx>(tcx: TyCtxt<'tcx>, adt: DefId, ty: ty::Ty<'tcx>, tr: DefId) -> bool {
    use rustc_infer::infer::TyCtxtInferExt;
    use rustc_trait_selection::infer::InferCtxtExt;
    // (a trait with parameters of its own is not asked: it may hold)
    if tcx.generics_of(tr).own_params.len() > 1 {
        return true;
    }
    let env = tcx.param_env(adt);
    let infcx = tcx.infer_ctxt().build(ty::TypingMode::non_body_analysis());
    infcx.type_implements_trait(tr, [ty], env).may_apply()
}

/// The method `name` of a trait, or all its methods. Of a trait of the package's own, every
/// implementation there is and the default body; of one the package only re-exports, those
/// the package writes: the code at fault is the package's.
fn method_of_trait(
    tcx: TyCtxt<'_>,
    krate: CrateNum,
    tr: DefId,
    name: Option<&str>,
    out: &mut Named,
) {
    let methods: Vec<DefId> = tcx
        .associated_items(tr)
        .in_definition_order()
        .filter(|i| i.is_fn() && name.is_none_or(|n| i.name().as_str() == n))
        .map(|i| i.def_id)
        .collect();
    if methods.is_empty() {
        return;
    }
    out.owners.insert(tr);
    let own = tr.krate == krate;
    if own {
        out.fns.extend(methods.iter().copied());
    }
    for i in tcx.all_impls(tr) {
        if !own && i.krate != krate {
            continue;
        }
        let written = tcx.impl_item_implementor_ids(i);
        let ty = adt_of(tcx.impl_trait_ref(i).skip_binder().self_ty());
        for m in &methods {
            match (written.get(m), ty) {
                (Some(d), _) => {
                    out.fns.insert(*d);
                }
                (None, Some(t)) => {
                    out.of_type.insert((*m, t));
                }
                (None, None) => {}
            }
        }
        out.owners.extend(ty);
    }
}

/// What a library's users may run through it that no instance shows: its generic functions'
/// code, by definition, and what its public interface hands them.
#[derive(Default)]
struct Library {
    /// The functions its generic functions' code leads to, each with the first edge to it.
    reached: HashMap<DefId, Option<(DefId, rustc_span::Span, Edge)>>,
    /// The traits' methods that code calls on a type its users choose.
    chosen: HashSet<DefId>,
    /// The types that code hands to the standard library, which calls their methods.
    handed: HashSet<DefId>,
    /// The other crates' items the public interface names: re-exported, or in a signature.
    exposed: HashSet<DefId>,
    /// A body was not read.
    unread: bool,
}

impl Library {
    fn of(cx: &Cx<'_>, generic: &[DefId]) -> Library {
        let tcx = cx.tcx;
        let mut out = Library {
            exposed: exposed(cx),
            ..Default::default()
        };
        let mut queue: VecDeque<DefId> = VecDeque::new();
        for g in generic {
            out.reached.insert(*g, None);
            queue.push_back(*g);
        }
        while let Some(did) = queue.pop_front() {
            if !tcx.is_mir_available(did) {
                out.unread |= !tcx.is_foreign_item(did)
                    && !matches!(tcx.def_kind(did), DefKind::Ctor(..))
                    && tcx.intrinsic(did).is_none();
                continue;
            }
            for (def, args, span) in callees(tcx.optimized_mir(did)) {
                let mut next = vec![def];
                let edge = match args {
                    Some(_) => Edge::Call {
                        named: path_of(tcx, def),
                    },
                    None => Edge::Built,
                };
                if let Some(args) = args {
                    let env = ty::TypingEnv::post_analysis(tcx, did);
                    let args = tcx
                        .try_normalize_erasing_regions(env, ty::Unnormalized::new_wip(args))
                        .unwrap_or(args);
                    if cx.std_crate(def.krate) {
                        out.handed.extend(
                            args.types()
                                .flat_map(|t| t.walk())
                                .filter_map(|g| g.as_type().and_then(adt_of))
                                .filter(|d| !cx.std_crate(d.krate)),
                        );
                    }
                    if tcx.trait_of_assoc(def).is_some() {
                        match ty::Instance::try_resolve(tcx, env, def, args) {
                            Ok(Some(i)) => next = vec![i.def_id()],
                            _ => {
                                out.chosen.insert(def);
                                continue;
                            }
                        }
                    }
                }
                for n in next {
                    if !cx.std_crate(n.krate) && !out.reached.contains_key(&n) {
                        out.reached.insert(n, Some((did, span, edge.clone())));
                        queue.push_back(n);
                    }
                }
            }
        }
        out
    }

    /// The calls that lead to a function this read, from the first one's caller.
    fn chain(&self, tcx: TyCtxt<'_>, to: DefId) -> Vec<ViaStep> {
        let mut out = Vec::new();
        let mut cur = to;
        while let Some(Some((p, span, edge))) = self.reached.get(&cur) {
            let (loc, expansion) = locate(tcx, *span);
            out.push(ViaStep {
                caller: path_of(tcx, *p),
                span: loc,
                text: None,
                edge: Some(edge.clone()),
                expansion,
                caller_at: crate::names::item_at(tcx, *p, None),
                head: cited_head(tcx, *span),
                mark: cited_mark(tcx, *span),
            });
            cur = *p;
        }
        out
    }
}

/// The functions a body names, with their arguments, and the closures and coroutines it builds.
#[allow(clippy::type_complexity)]
fn callees<'tcx>(
    body: &mir::Body<'tcx>,
) -> Vec<(DefId, Option<ty::GenericArgsRef<'tcx>>, rustc_span::Span)> {
    use mir::visit::Visitor;
    struct V<'a, 'tcx> {
        body: &'a mir::Body<'tcx>,
        out: Vec<(DefId, Option<ty::GenericArgsRef<'tcx>>, rustc_span::Span)>,
    }
    impl<'tcx> Visitor<'tcx> for V<'_, 'tcx> {
        fn visit_const_operand(&mut self, c: &mir::ConstOperand<'tcx>, _: mir::Location) {
            if let ty::FnDef(def, args) = *c.const_.ty().kind() {
                self.out.push((def, Some(args.skip_binder()), c.span));
            }
        }
        fn visit_rvalue(&mut self, r: &mir::Rvalue<'tcx>, l: mir::Location) {
            if let mir::Rvalue::Aggregate(k, _) = r
                && let mir::AggregateKind::Closure(def, _)
                | mir::AggregateKind::Coroutine(def, _)
                | mir::AggregateKind::CoroutineClosure(def, _) = **k
            {
                self.out.push((def, None, self.body.source_info(l).span));
            }
            self.super_rvalue(r, l);
        }
    }
    let mut v = V {
        body,
        out: Vec::new(),
    };
    v.visit_body(body);
    v.out
}

/// The items of other crates a library's public interface names: what it re-exports, and the
/// types in its public signatures, fields and aliases.
fn exposed(cx: &Cx<'_>) -> HashSet<DefId> {
    let tcx = cx.tcx;
    let mut out = HashSet::new();
    let mut seen = HashSet::new();
    let mut modules = vec![LOCAL_CRATE.as_def_id()];
    while let Some(m) = modules.pop() {
        if !seen.insert(m) {
            continue;
        }
        // (another crate's module it re-exports, with what that one re-exports)
        let children = match m.as_local() {
            Some(l) => tcx.module_children_local(l),
            None => tcx.module_children(m),
        };
        for c in children.iter().filter(|c| c.vis.is_public()) {
            let Some(d) = c.res.opt_def_id() else {
                continue;
            };
            if cx.std_crate(d.krate) {
                continue;
            }
            match c.res {
                Res::Def(DefKind::Mod, _) => modules.push(d),
                Res::Def(DefKind::TyAlias, _) => out.extend(adt_of(tcx.type_of(d).skip_binder())),
                _ => {}
            }
            if !d.is_local() {
                out.insert(d);
            }
        }
    }
    let vis = tcx.effective_visibilities(());
    let mut name = |t: ty::Ty<'_>| {
        let mut stack: Vec<ty::Ty<'_>> = Vec::new();
        stack.extend(t.walk().filter_map(|g| g.as_type()));
        for t in stack {
            if let Some(d) = adt_of(t) {
                out.insert(d);
            }
        }
    };
    for l in tcx.hir_crate_items(()).definitions() {
        if !vis.is_reachable(l) {
            continue;
        }
        match tcx.def_kind(l) {
            DefKind::Fn | DefKind::AssocFn => {
                let sig = tcx.fn_sig(l).instantiate_identity().skip_binder();
                for t in sig.inputs_and_output {
                    name(t);
                }
                // (`impl Trait` in the result: the type behind it)
                for g in sig.output().walk() {
                    if let Some(t) = g.as_type()
                        && let ty::Alias(_, a) = t.kind()
                        && let ty::AliasTyKind::Opaque { def_id } = a.kind
                    {
                        name(tcx.type_of(def_id).skip_binder());
                    }
                }
            }
            DefKind::Struct | DefKind::Enum | DefKind::Union => {
                for f in tcx.adt_def(l).all_fields() {
                    if f.vis.is_public() {
                        name(tcx.type_of(f.did).skip_binder());
                    }
                }
            }
            DefKind::TyAlias | DefKind::Static { .. } | DefKind::Const => {
                name(tcx.type_of(l).skip_binder());
            }
            DefKind::AssocTy if tcx.impl_of_assoc(l.to_def_id()).is_some() => {
                name(tcx.type_of(l).skip_binder());
            }
            _ => {}
        }
    }
    out
}

/// What the compiler runs for the values of the constants the reached code names and of the
/// statics it refers to: the results are in the artifact, the functions are not.
struct Evaluated {
    fns: HashSet<DefId>,
    /// The crates of the statics whose initializers are not at hand: the compiler keeps none of
    /// another crate's.
    unread: HashSet<CrateNum>,
}

fn evaluated(cx: &Cx<'_>, reached: &HashSet<DefId>, statics: &HashSet<DefId>) -> Evaluated {
    let tcx = cx.tcx;
    let consts = |body: &mir::Body<'_>| -> Vec<DefId> {
        body.required_consts
            .iter()
            .flatten()
            .filter_map(|c| match c.const_ {
                mir::Const::Unevaluated(u, _) => Some(u.def),
                mir::Const::Ty(_, c) => match c.kind() {
                    ty::ConstKind::Alias(_, a) => Some(match a.kind {
                        ty::AliasConstKind::Projection { def_id }
                        | ty::AliasConstKind::InherentSelf { def_id }
                        | ty::AliasConstKind::InherentImpl { def_id }
                        | ty::AliasConstKind::Free { def_id }
                        | ty::AliasConstKind::Anon { def_id } => def_id,
                    }),
                    _ => None,
                },
                mir::Const::Val(..) => None,
            })
            .collect()
    };
    let mut seen: HashSet<DefId> = HashSet::new();
    let mut unread: HashSet<CrateNum> = HashSet::new();
    let mut stack: Vec<DefId> = reached
        .iter()
        .filter(|d| !cx.std_crate(d.krate) && tcx.is_mir_available(**d))
        .flat_map(|d| consts(tcx.optimized_mir(*d)))
        .chain(statics.iter().copied())
        .collect();
    while let Some(d) = stack.pop() {
        // (a trait's constant: any implementation's, the type being known to instances alone)
        if let Some(t) = tcx.trait_of_assoc(d)
            && matches!(tcx.def_kind(d), DefKind::AssocConst)
            && !seen.contains(&d)
        {
            stack.extend(
                tcx.all_impls(t)
                    .filter_map(|i| tcx.impl_item_implementor_ids(i).get(&d).copied()),
            );
            if !tcx.defaultness(d).has_value() {
                continue;
            }
        }
        // (a constant whose value is written out has no body, and runs nothing)
        if cx.std_crate(d.krate)
            || !seen.insert(d)
            || tcx.is_foreign_item(d)
            || match tcx.def_kind(d) {
                DefKind::Const | DefKind::AssocConst | DefKind::AnonConst => {
                    tcx.trivial_const(d).is_some()
                }
                DefKind::Fn | DefKind::AssocFn | DefKind::Closure => !tcx.is_const_fn(d),
                DefKind::Static { .. } if !d.is_local() => {
                    unread.insert(d.krate);
                    true
                }
                DefKind::Static { .. } => false,
                _ => true,
            }
        {
            continue;
        }
        let body = tcx.mir_for_ctfe(d);
        stack.extend(consts(body));
        for (f, args, _) in callees(body) {
            stack.push(f);
            if let Some(args) = args
                && let Ok(Some(i)) = ty::Instance::try_resolve(
                    tcx,
                    ty::TypingEnv::post_analysis(tcx, d),
                    f,
                    tcx.erase_and_anonymize_regions(args),
                )
            {
                stack.push(i.def_id());
            }
        }
    }
    Evaluated { fns: seen, unread }
}

/// Does a macro of one of `crates` write code of the reached functions?
fn expands(tcx: TyCtxt<'_>, reached: &HashSet<DefId>, crates: &HashSet<CrateNum>) -> bool {
    let mut seen: HashSet<rustc_span::SyntaxContext> = HashSet::new();
    reached.iter().any(|d| {
        if crates.contains(&d.krate) || !tcx.is_mir_available(*d) {
            return false;
        }
        // (and the constants the compiler makes of its expressions: `&(4 * 2)`)
        std::iter::once(tcx.optimized_mir(*d))
            .chain(tcx.promoted_mir(*d).iter())
            .flat_map(|b| b.basic_blocks.iter())
            .flat_map(|b| {
                b.statements
                    .iter()
                    .map(|s| s.source_info.span)
                    .chain(b.terminator.iter().map(|t| t.source_info.span))
            })
            .any(|span| {
                let mut ctxt = span.ctxt();
                while !ctxt.is_root() && seen.insert(ctxt) {
                    let e = ctxt.outer_expn_data();
                    if e.macro_def_id.is_some_and(|m| crates.contains(&m.krate)) {
                        return true;
                    }
                    ctxt = e.call_site.ctxt();
                }
                false
            })
    })
}

/// The calls that lead to an instance the walk reached: its caller first, the entry point last.
fn chain(w: &Walker<'_, '_>, inst: Instance) -> Vec<From> {
    let mut out: Vec<From> = Vec::new();
    let mut seen = HashSet::from([inst]);
    let mut cur = inst;
    loop {
        let from = match (w.parent.get(&cur), w.usage_parent.get(&cur)) {
            (Some(f), _) => f.clone(),
            (None, Some((p, span, edge))) => walk::step_of(w.cx.tcx, &cur, *p, *span, edge.clone()),
            (None, None) => return out,
        };
        if !seen.insert(from.inst) {
            return out;
        }
        cur = from.inst;
        out.push(from);
    }
}

/// How long the chain to an instance is, without making its steps.
fn depth(w: &Walker<'_, '_>, inst: Instance) -> usize {
    let mut seen = HashSet::from([inst]);
    let mut cur = inst;
    while let Some(p) = w
        .parent
        .get(&cur)
        .map(|f| f.inst)
        .or_else(|| w.usage_parent.get(&cur).map(|(p, ..)| *p))
    {
        if !seen.insert(p) {
            break;
        }
        cur = p;
    }
    seen.len()
}

/// The answers to `ADVISORIES_ENV`. `complete`: the walk met no limit and every item it visited
/// was read; `generic`: a library's generic functions, which no instance walks.
pub(crate) fn answers(
    w: &Walker<'_, '_>,
    complete: bool,
    generic: &[DefId],
) -> Vec<AdvisoryAnswer> {
    let asked = asked();
    if asked.is_empty() {
        return Vec::new();
    }
    let cx = &*w.cx;
    let tcx = cx.tcx;
    // what was walked, by function
    let mut walked: HashMap<DefId, Vec<Instance>> = HashMap::new();
    for i in w.seen.iter().chain(&w.usage_seen) {
        walked
            .entry(rustc_internal::internal(tcx, i.def.def_id()))
            .or_default()
            .push(*i);
    }
    let defs: HashSet<DefId> = walked.keys().copied().collect();
    let library = rustc_public::entry_fn()
        .is_none()
        .then(|| catch_unwind(AssertUnwindSafe(|| Library::of(cx, generic))).ok());
    // (what a library's users run was not all read)
    let complete = complete && !matches!(library, Some(None));
    let library = library.flatten();
    let constants = std::cell::OnceCell::new();
    asked
        .into_iter()
        .map(|a| {
            let found = catch_unwind(AssertUnwindSafe(|| {
                answer(
                    w,
                    &a,
                    complete,
                    &walked,
                    &defs,
                    library.as_ref(),
                    &constants,
                )
            }))
            .unwrap_or_else(|_| Found::Open("the name could not be looked up".into()));
            AdvisoryAnswer {
                dir: a.dir,
                path: a.path,
                found,
            }
        })
        .collect()
}

fn answer(
    w: &Walker<'_, '_>,
    a: &Asked,
    complete: bool,
    walked: &HashMap<DefId, Vec<Instance>>,
    defs: &HashSet<DefId>,
    library: Option<&Library>,
    constants: &std::cell::OnceCell<Evaluated>,
) -> Found {
    let cx = &*w.cx;
    let tcx = cx.tcx;
    // the package's crates: by their library's name and where their sources are, as the crate
    // sets of the walk
    let set = CrateSet::one(&a.lib, &a.dir);
    let mut crates: HashSet<CrateNum> = HashSet::new();
    for &c in tcx.crates(()) {
        if tcx.crate_name(c).as_str() != a.lib {
            continue;
        }
        match cx.crate_root(c) {
            Some(r) if set.contains(&a.lib, || Some(r.clone())) => {
                crates.insert(c);
            }
            Some(_) => {}
            None => {
                return Found::Open(format!(
                    "which package the crate {} is of is not known",
                    a.lib
                ));
            }
        }
    }
    if crates.is_empty() {
        return Found::NotLinked;
    }
    let mut named = Named::default();
    for &c in &crates {
        let n = resolve(tcx, c, &a.path);
        named.fns.extend(n.fns);
        named.of_type.extend(n.of_type);
        named.under.extend(n.under);
        named.owners.extend(n.owners);
    }
    // (a path that is the defining one of a function no module lists)
    if named.is_empty() {
        named.fns.extend(
            defs.iter()
                .filter(|d| crates.contains(&d.krate))
                .filter(|d| path_of(tcx, **d) == a.path),
        );
    }
    if named.is_empty() {
        return Found::Unresolved;
    }

    let mut hits: Vec<(usize, String, Instance)> = walked
        .iter()
        .flat_map(|(d, is)| is.iter().map(move |i| (*d, *i)))
        .filter(|(d, i)| {
            named.has(tcx, *d, || {
                let i = rustc_internal::internal(tcx, *i);
                self_type(tcx, *d, i.args).and_then(adt_of)
            })
        })
        .map(|(_, i)| (depth(w, i), i.mangled_name(), i))
        .collect();
    hits.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let def_ref = |d: DefId| DefRef {
        krate: crate_ref(tcx, d),
        path: path_of(tcx, d),
        id: def_hash(tcx, d),
    };
    if let Some((_, _, i)) = hits.first() {
        return Found::Reached {
            function: def_ref(rustc_internal::internal(tcx, i.def.def_id())),
            name: instance_name(tcx, i),
            chain: {
                let steps = chain(w, *i);
                // (what a library's generic functions call has no caller in the walk: those
                // are read by definition)
                let first = steps.last().map_or(*i, |f| f.inst);
                let mut out: Vec<ViaStep> = steps.iter().map(|f| w.via_step(f)).collect();
                if let Some(l) = library {
                    out.extend(l.chain(tcx, rustc_internal::internal(tcx, first.def.def_id())));
                }
                out
            },
        };
    }
    if let Some(l) = library {
        let mut found: Vec<(String, DefId)> = l
            .reached
            .keys()
            .filter(|d| named.has(tcx, **d, || None))
            .map(|d| (path_of(tcx, *d), *d))
            .collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        if let Some((name, d)) = found.into_iter().next() {
            return Found::Reached {
                function: def_ref(d),
                name,
                chain: l.chain(tcx, d),
            };
        }
    }

    // not walked: is anything left open?
    if !complete {
        return Found::Open("the walk of the code is not complete".into());
    }
    if named.under.iter().any(|d| d.is_crate_root()) && w.crates.iter().any(|c| crates.contains(c))
    {
        return Found::Open("a static of the package is in the artifact".into());
    }
    if w.vtable_only.iter().any(|i| {
        let d = rustc_internal::internal(tcx, i.def.def_id());
        named.has(tcx, d, || {
            let i = rustc_internal::internal(tcx, *i);
            self_type(tcx, d, i.args).and_then(adt_of)
        })
    }) {
        return Found::Open(
            "a trait object the program makes has it, and no call of the object's was found".into(),
        );
    }
    let constants = constants.get_or_init(|| evaluated(cx, defs, &w.static_defs));
    if constants.fns.iter().any(|d| named.has(tcx, *d, || None)) {
        return Found::Open(
            "the compiler runs it for a constant: its result is in the artifact".into(),
        );
    }
    if named.under.iter().any(|d| d.is_crate_root()) && expands(tcx, defs, &crates) {
        return Found::Open("a macro of the package writes code the artifact runs".into());
    }
    if let Some(l) = library {
        let whole = named.under.iter().any(|d| d.is_crate_root());
        let chosen = |f: DefId| {
            tcx.trait_item_of(f).is_some_and(|m| l.chosen.contains(&m)) || l.chosen.contains(&f)
        };
        if named.fns.iter().copied().any(chosen)
            || named.of_type.iter().any(|(f, _)| chosen(*f))
            || whole
                && l.chosen.iter().any(|m| {
                    tcx.trait_of_assoc(*m)
                        .is_some_and(|t| tcx.all_impls(t).any(|i| crates.contains(&i.krate)))
                })
        {
            return Found::Open(
                "generic code of the library calls the method on a type its users choose".into(),
            );
        }
        if named.owners.iter().any(|o| l.handed.contains(o))
            || whole && l.handed.iter().any(|d| crates.contains(&d.krate))
        {
            return Found::Open(
                "generic code of the library hands a value of the type to the standard library"
                    .into(),
            );
        }
        if l.exposed.iter().any(|d| {
            named.fns.contains(d)
                || named.owners.contains(d)
                || whole && crates.contains(&d.krate)
                || named
                    .fns
                    .iter()
                    .any(|f| within(tcx, *f, &HashSet::from([*d])))
        }) {
            return Found::Open(
                "the library's public interface gives its users the package's items".into(),
            );
        }
        if l.unread {
            return Found::Open(
                "a function of the library's generic code has no body to read".into(),
            );
        }
    }
    // (only a `const fn` is run for a static, or a trait's constant that calls one: of a function
    // asked about by name that is known)
    let runs = !named.under.is_empty()
        || named
            .fns
            .iter()
            .chain(named.of_type.iter().map(|(f, _)| f))
            .any(|f| tcx.is_const_fn(*f));
    let mut statics: Vec<String> = constants
        .unread
        .iter()
        .filter(|_| runs)
        .filter_map(|c| cx.crate_root(*c))
        .map(|p| p.display().to_string())
        .collect();
    statics.sort();
    Found::NotReached { statics }
}
