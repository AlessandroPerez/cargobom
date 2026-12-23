//! What a library's users may run through it that no instance in its own build shows, for the
//! answers on advisories (`advisories`): its generic functions' code, read by definition, and
//! what its public interface hands them.
//!
//! What is read is kept in two sets. `reached`: a function the code calls or names, one a
//! constant or a static it uses holds, one that drops a value it makes, whatever the users
//! choose. `possible`: one that only a choice leads to: a trait's method called on a type
//! parameter or through a trait object, for the types the code read names; a method the standard
//! library may call of a value handed to it; the methods of what the public interface gives.
//! What is in neither is not run through the library by any way this module knows of, and where
//! it could not read something it says so (`unread`).

use super::*;
use crate::advisories::adt_of;
use rustc_hir::def::DefKind;
use rustc_middle::{mir, ty};
use rustc_span::def_id::{DefId, LOCAL_CRATE};

/// How a function, a static or a constant was first come to: from which item, where, and how.
pub(crate) type Step = (DefId, rustc_span::Span, Edge);

#[derive(Default)]
pub(crate) struct Library {
    /// What the generic functions' code leads to, each with the first step to it: functions,
    /// and the statics and constants it goes through.
    pub(crate) reached: HashMap<DefId, Option<Step>>,
    /// What it may lead to, and by what.
    pub(crate) possible: HashMap<DefId, &'static str>,
    /// The traits' methods that code calls on a type its users choose, or on a trait object.
    pub(crate) chosen: HashSet<DefId>,
    /// The types that code hands to the standard library, which calls their methods.
    pub(crate) handed: HashSet<DefId>,
    /// The other crates' items the public interface names: re-exported, or in a signature.
    pub(crate) exposed: HashSet<DefId>,
    /// A body or a value was not read.
    pub(crate) unread: bool,
    /// The types the code read names.
    types: HashSet<DefId>,
    /// The traits' constants whose value depends on a type its users choose.
    chosen_consts: HashSet<DefId>,
}

const GIVEN: &str = "what the library's public interface gives its users may run it";
const CHOSEN: &str = "generic code of the library may run it, by a trait's method or constant";
const HANDED: &str =
    "the standard library may run it, for a value generic code of the library hands it";
const NAMED: &str = "a constant that depends on a type the library's users choose may hold it";

impl Library {
    /// `generic`: the library's generic functions its users can call; `walked`: the types the
    /// walk of its other functions gives as type arguments.
    pub(crate) fn of(cx: &Cx<'_>, generic: &[DefId], walked: HashSet<DefId>) -> Library {
        let tcx = cx.tcx;
        let mut out = Library {
            exposed: crate::advisories::exposed(cx),
            types: walked,
            ..Default::default()
        };
        // what is run whatever the users choose
        let mut queue: VecDeque<DefId> = generic.iter().copied().collect();
        // (a function a public constant holds is the users' to call)
        let vis = tcx.effective_visibilities(());
        for l in tcx.hir_crate_items(()).definitions() {
            if !matches!(tcx.def_kind(l), DefKind::Const | DefKind::AssocConst) {
                continue;
            }
            let given = vis.is_reachable(l)
                || tcx
                    .impl_of_assoc(l.to_def_id())
                    .is_some_and(|i| tcx.impl_is_of_trait(i));
            if given && may_hold(tcx, tcx.type_of(l).skip_binder(), 0) {
                if tcx.generics_of(l).requires_monomorphization(tcx) {
                    out.possible.insert(l.to_def_id(), NAMED);
                } else {
                    queue.push_back(l.to_def_id());
                }
            }
        }
        out.reached.extend(queue.iter().map(|d| (*d, None)));
        while let Some(did) = queue.pop_front() {
            for (n, span, edge) in out.edges(cx, did) {
                if let std::collections::hash_map::Entry::Vacant(e) = out.reached.entry(n) {
                    e.insert(Some((did, span, edge)));
                    queue.push_back(n);
                }
            }
        }

        // what a choice may lead to, until nothing is added
        let impls = Impls::of(tcx);
        let mut queue: VecDeque<DefId> = out.possible.keys().copied().collect();
        let mut seeds: Vec<(DefId, &'static str)> = Vec::new();
        for d in &out.exposed {
            out.types.insert(*d);
            seeds.extend(given(tcx, &impls, *d).into_iter().map(|m| (m, GIVEN)));
        }
        let mut done: HashSet<(DefId, DefId)> = HashSet::new();
        loop {
            out.choices(cx, &impls, &mut done, &mut seeds);
            for (d, why) in seeds.drain(..) {
                if !cx.std_crate(d.krate)
                    && !out.reached.contains_key(&d)
                    && !out.possible.contains_key(&d)
                {
                    out.possible.insert(d, why);
                    queue.push_back(d);
                }
            }
            if queue.is_empty() {
                break;
            }
            while let Some(did) = queue.pop_front() {
                let why = out.possible[&did];
                for (n, ..) in out.edges(cx, did) {
                    if !out.reached.contains_key(&n) && !out.possible.contains_key(&n) {
                        out.possible.insert(n, why);
                        queue.push_back(n);
                    }
                }
            }
        }
        out
    }

    /// The functions and constants the traits' methods and constants chosen so far may be, for
    /// the types named so far, and the methods the standard library may call of what it is
    /// handed.
    fn choices(
        &self,
        cx: &Cx<'_>,
        impls: &Impls,
        done: &mut HashSet<(DefId, DefId)>,
        seeds: &mut Vec<(DefId, &'static str)>,
    ) {
        let tcx = cx.tcx;
        for m in self.chosen.iter().chain(&self.chosen_consts) {
            let Some(t) = tcx.trait_of_assoc(*m) else {
                continue;
            };
            let default = tcx.defaultness(*m).has_value();
            for i in tcx.all_impls(t) {
                let own = adt_of(tcx.impl_trait_ref(i).skip_binder().self_ty());
                if cx.std_crate(i.krate)
                    || own.is_some_and(|a| !a.is_local() && !self.types.contains(&a))
                    || !done.insert((*m, i))
                {
                    continue;
                }
                match tcx.impl_item_implementor_ids(i).get(m) {
                    Some(d) => seeds.push((*d, CHOSEN)),
                    None if default => seeds.push((*m, CHOSEN)),
                    None => {}
                }
            }
        }
        for a in &self.handed {
            for i in impls.of_type.get(a).into_iter().flatten() {
                let Some(t) = tcx.impl_opt_trait_id(*i) else {
                    continue;
                };
                if cx.std_crate(t.krate) && done.insert((*a, *i)) {
                    seeds.extend(methods(tcx, *i).into_iter().map(|d| (d, HANDED)));
                }
            }
        }
    }

    /// What the item's code or value leads to.
    fn edges<'tcx>(&mut self, cx: &Cx<'tcx>, did: DefId) -> Vec<Step> {
        let tcx = cx.tcx;
        let mut out = Vec::new();
        let whole = |s: &mut Library, body, out: &mut Vec<Step>| {
            s.body(cx, did, body, out);
            for p in tcx.promoted_mir(did) {
                s.body(cx, did, p, out);
            }
        };
        match tcx.def_kind(did) {
            DefKind::Static { .. } => {
                if tcx.is_foreign_item(did) {
                    return out;
                }
                let value = rustc_public::mir::mono::StaticDef::try_from(rustc_public::CrateItem(
                    rustc_internal::stable(did),
                ))
                .ok()
                .and_then(|s| {
                    catch_unwind(AssertUnwindSafe(|| s.eval_initializer().ok()))
                        .ok()
                        .flatten()
                });
                match value {
                    Some(a) => self.memory(cx, did, &a, name_span(tcx, did), true, &mut out),
                    None => self.unread = true,
                }
            }
            DefKind::Const | DefKind::AssocConst | DefKind::AnonConst => {
                if tcx.generics_of(did).requires_monomorphization(tcx) {
                    // (a trait's constant without a value has nothing to read)
                    if tcx.trait_of_assoc(did).is_none() || tcx.defaultness(did).has_value() {
                        whole(self, tcx.mir_for_ctfe(did), &mut out);
                    }
                } else if let Ok(v) = tcx.const_eval_poly(did) {
                    let ty = tcx.type_of(did).instantiate_identity().skip_norm_wip();
                    let c = mir::Const::Val(v, ty);
                    self.value(cx, did, c, name_span(tcx, did), true, &mut out);
                } else {
                    self.unread = true;
                }
            }
            _ if tcx.is_mir_available(did) => whole(self, tcx.optimized_mir(did), &mut out),
            _ if tcx.is_foreign_item(did) => {
                if let Some(d) = cx.defined_as(did) {
                    out.push((
                        d,
                        name_span(tcx, did),
                        Edge::Call {
                            named: String::new(),
                        },
                    ));
                }
            }
            // (a trait's method without a body is one of `chosen`)
            DefKind::Ctor(..) => {}
            _ => {
                self.unread |= tcx.intrinsic(did).is_none()
                    && (tcx.trait_of_assoc(did).is_none() || tcx.defaultness(did).has_value());
            }
        }
        out.retain(|(d, ..)| !cx.std_crate(d.krate));
        out
    }

    /// What a body leads to.
    fn body<'tcx>(
        &mut self,
        cx: &Cx<'tcx>,
        did: DefId,
        body: &mir::Body<'tcx>,
        out: &mut Vec<Step>,
    ) {
        use mir::visit::Visitor;
        let tcx = cx.tcx;
        let env = ty::TypingEnv::post_analysis(tcx, did);
        let mut v = Names {
            tcx,
            body,
            consts: Vec::new(),
            built: Vec::new(),
            objects: Vec::new(),
            dropped: Vec::new(),
            statics: Vec::new(),
        };
        v.visit_body(body);
        for l in &body.local_decls {
            self.name_types(cx, l.ty);
        }
        for (c, span) in v.consts {
            if let ty::FnDef(def, args) = *c.ty().kind() {
                self.function(cx, did, def, args.skip_binder(), span, None, out);
            } else {
                self.constant(cx, did, c, span, out);
            }
        }
        out.extend(v.built.into_iter().map(|(d, s)| (d, s, Edge::Built)));
        out.extend(v.statics.into_iter().map(|(d, s)| (d, s, Edge::Static)));
        for (t, span) in v.objects {
            let t = tcx
                .try_normalize_erasing_regions(env, ty::Unnormalized::new_wip(t))
                .unwrap_or(t);
            // (behind the pointer that is made one to a trait object)
            for t in t.walk().filter_map(|g| g.as_type()) {
                self.handed
                    .extend(adt_of(t).filter(|d| !cx.std_crate(d.krate)));
            }
            let inner = t.builtin_deref(true).unwrap_or(t);
            for d in destructors(cx, inner) {
                out.push((d, span, Edge::Object));
            }
        }
        for (t, span) in v.dropped {
            let t = tcx
                .try_normalize_erasing_regions(env, ty::Unnormalized::new_wip(t))
                .unwrap_or(t);
            for d in destructors(cx, t) {
                out.push((d, span, Edge::Drop));
            }
        }
    }

    /// The types a type names, of crates other than the standard library's.
    fn name_types(&mut self, cx: &Cx<'_>, t: ty::Ty<'_>) {
        for g in t.walk() {
            if let Some(d) = g.as_type().and_then(adt_of)
                && !cx.std_crate(d.krate)
            {
                self.types.insert(d);
            }
        }
    }

    /// A function the code of `did` names with its arguments. `edge`: how, where it is no call.
    #[allow(clippy::too_many_arguments)]
    fn function<'tcx>(
        &mut self,
        cx: &Cx<'tcx>,
        did: DefId,
        def: DefId,
        args: ty::GenericArgsRef<'tcx>,
        span: rustc_span::Span,
        edge: Option<Edge>,
        out: &mut Vec<Step>,
    ) {
        let tcx = cx.tcx;
        let edge = edge.unwrap_or_else(|| Edge::Call {
            named: path_of(tcx, def),
        });
        let env = ty::TypingEnv::post_analysis(tcx, did);
        let args = tcx
            .try_normalize_erasing_regions(env, ty::Unnormalized::new_wip(args))
            .unwrap_or(args);
        for t in args.types() {
            self.name_types(cx, t);
            if cx.std_crate(def.krate) {
                for t in t.walk().filter_map(|g| g.as_type()) {
                    self.handed
                        .extend(adt_of(t).filter(|d| !cx.std_crate(d.krate)));
                }
            }
        }
        if tcx.trait_of_assoc(def).is_none() {
            out.push((def, span, edge));
            return;
        }
        match ty::Instance::try_resolve(tcx, env, def, args) {
            Ok(Some(i)) if !matches!(i.def, ty::InstanceKind::Virtual(..)) => {
                out.push((i.def_id(), span, edge));
            }
            _ => {
                self.chosen.insert(def);
            }
        }
    }

    /// A constant the code of `did` uses.
    fn constant<'tcx>(
        &mut self,
        cx: &Cx<'tcx>,
        did: DefId,
        c: mir::Const<'tcx>,
        span: rustc_span::Span,
        out: &mut Vec<Step>,
    ) {
        let tcx = cx.tcx;
        self.name_types(cx, c.ty());
        let (def, args) = match c {
            mir::Const::Val(..) => return self.value(cx, did, c, span, false, out),
            // (a constant expression over the type's own parameters: a length)
            mir::Const::Ty(..) => return,
            mir::Const::Unevaluated(u, _) => {
                if u.promoted.is_some() {
                    // (read with the body it is of)
                    return;
                }
                (u.def, u.args)
            }
        };
        if !may_hold(tcx, c.ty(), 0) {
            return;
        }
        use ty::TypeVisitableExt;
        if !args.has_non_region_param() {
            let env = ty::TypingEnv::post_analysis(tcx, did);
            match c.eval(tcx, env, span) {
                Ok(v) => {
                    self.value(cx, did, mir::Const::Val(v, c.ty()), span, false, out);
                }
                Err(_) => self.unread = true,
            }
        } else if tcx.trait_of_assoc(def).is_some() {
            self.chosen_consts.insert(def);
        } else {
            // (its own code names what it may hold)
            self.possible.entry(def).or_insert(NAMED);
        }
    }

    /// A constant's value: the closures and functions its type names, and what its memory
    /// points at.
    fn value<'tcx>(
        &mut self,
        cx: &Cx<'tcx>,
        did: DefId,
        c: mir::Const<'tcx>,
        span: rustc_span::Span,
        held: bool,
        out: &mut Vec<Step>,
    ) {
        let edge = || if held { Edge::Held } else { Edge::Constant };
        for t in c.ty().walk().filter_map(|g| g.as_type()) {
            match *t.kind() {
                ty::Closure(d, _) => out.push((d, span, edge())),
                ty::FnDef(d, args) => {
                    self.function(cx, did, d, args.skip_binder(), span, Some(edge()), out);
                }
                _ => {}
            }
        }
        if let ConstantKind::Allocated(a) = rustc_internal::stable(c).kind() {
            self.memory(cx, did, a, span, held, out);
        }
    }

    /// What the memory of a value points at: functions, trait objects' methods, statics.
    /// `held`: the value is that of the static or constant `did` itself, not of one its code
    /// uses.
    fn memory<'tcx>(
        &mut self,
        cx: &Cx<'tcx>,
        did: DefId,
        a: &rustc_public::ty::Allocation,
        span: rustc_span::Span,
        held: bool,
        out: &mut Vec<Step>,
    ) {
        let tcx = cx.tcx;
        let edge = || if held { Edge::Held } else { Edge::Constant };
        let (mut found, mut statics) = (Vec::new(), Vec::new());
        walk::alloc_callees(tcx, a, &mut found, &mut statics, &mut Vec::new(), 0);
        for s in statics {
            let d = rustc_internal::internal(tcx, s.def_id());
            out.push((d, span, if held { Edge::Held } else { Edge::Static }));
        }
        for i in found {
            let i = rustc_internal::internal(tcx, i);
            if !cx.std_crate(i.def_id().krate) {
                out.push((i.def_id(), span, edge()));
                continue;
            }
            // (the compiler's own function for a closure, a value dropped: what it is for)
            for t in i.args.types() {
                self.name_types(cx, t);
                out.extend(destructors(cx, t).into_iter().map(|d| (d, span, edge())));
                for t in t.walk().filter_map(|g| g.as_type()) {
                    match *t.kind() {
                        ty::Closure(d, _) => out.push((d, span, edge())),
                        ty::FnDef(d, args) => {
                            self.function(cx, did, d, args.skip_binder(), span, Some(edge()), out);
                        }
                        ty::Adt(d, _) if !cx.std_crate(d.did().krate) => {
                            self.handed.insert(d.did());
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// The steps that lead to an item this read, from the first one's caller.
    pub(crate) fn chain(&self, tcx: TyCtxt<'_>, to: DefId) -> Vec<ViaStep> {
        let mut out = Vec::new();
        let mut cur = to;
        while let Some(Some((p, span, edge))) = self.reached.get(&cur) {
            out.push(step_at(
                tcx,
                path_of(tcx, *p),
                crate::names::item_at(tcx, *p, None),
                *span,
                edge.clone(),
            ));
            cur = *p;
        }
        out
    }

    /// The functions among what is reached or, with why, possible.
    pub(crate) fn is_fn(tcx: TyCtxt<'_>, d: DefId) -> bool {
        tcx.def_kind(d).is_fn_like()
    }
}

/// A step as the facts write it, from an item that is no walked instance.
pub(crate) fn step_at(
    tcx: TyCtxt<'_>,
    caller: String,
    caller_at: Option<rcbom_facts::ItemAt>,
    span: rustc_span::Span,
    edge: Edge,
) -> ViaStep {
    let (loc, expansion) = locate(tcx, span);
    ViaStep {
        caller,
        span: loc,
        text: None,
        edge: Some(edge),
        expansion,
        caller_at,
        head: cited_head(tcx, span),
        mark: cited_mark(tcx, span),
    }
}

/// Where an item is named.
pub(crate) fn name_span(tcx: TyCtxt<'_>, did: DefId) -> rustc_span::Span {
    tcx.def_ident_span(did).unwrap_or_else(|| tcx.def_span(did))
}

/// What a body names.
struct Names<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    body: &'a mir::Body<'tcx>,
    consts: Vec<(mir::Const<'tcx>, rustc_span::Span)>,
    built: Vec<(DefId, rustc_span::Span)>,
    objects: Vec<(ty::Ty<'tcx>, rustc_span::Span)>,
    dropped: Vec<(ty::Ty<'tcx>, rustc_span::Span)>,
    statics: Vec<(DefId, rustc_span::Span)>,
}

impl<'tcx> mir::visit::Visitor<'tcx> for Names<'_, 'tcx> {
    fn visit_const_operand(&mut self, c: &mir::ConstOperand<'tcx>, _: mir::Location) {
        self.consts.push((c.const_, c.span));
    }
    fn visit_rvalue(&mut self, r: &mir::Rvalue<'tcx>, l: mir::Location) {
        let span = self.body.source_info(l).span;
        match r {
            mir::Rvalue::Aggregate(k, _) => {
                if let mir::AggregateKind::Closure(def, _)
                | mir::AggregateKind::Coroutine(def, _)
                | mir::AggregateKind::CoroutineClosure(def, _) = **k
                {
                    self.built.push((def, span));
                }
            }
            mir::Rvalue::Cast(
                mir::CastKind::PointerCoercion(ty::adjustment::PointerCoercion::Unsize, _),
                op,
                _,
            ) => self
                .objects
                .push((op.ty(&self.body.local_decls, self.tcx), span)),
            mir::Rvalue::ThreadLocalRef(d) => self.statics.push((*d, span)),
            _ => {}
        }
        self.super_rvalue(r, l);
    }
    fn visit_terminator(&mut self, t: &mir::Terminator<'tcx>, l: mir::Location) {
        if let mir::TerminatorKind::Drop { place, .. } = &t.kind {
            self.dropped.push((
                place.ty(&self.body.local_decls, self.tcx).ty,
                t.source_info.span,
            ));
        }
        self.super_terminator(t, l);
    }
}

/// The `Drop::drop` a value of the type runs when dropped: its own, and those of what it holds.
/// Of a standard-library type, those of its type arguments (`Vec<T>`: `T`'s).
fn destructors<'tcx>(cx: &Cx<'tcx>, t: ty::Ty<'tcx>) -> Vec<DefId> {
    fn go<'tcx>(
        cx: &Cx<'tcx>,
        t: ty::Ty<'tcx>,
        seen: &mut HashSet<ty::Ty<'tcx>>,
        out: &mut Vec<DefId>,
    ) {
        let tcx = cx.tcx;
        if !seen.insert(t) || seen.len() > 4096 {
            return;
        }
        match t.kind() {
            ty::Adt(def, args) => {
                if def.is_manually_drop() {
                    return;
                }
                if cx.std_crate(def.did().krate) {
                    args.types().for_each(|t| go(cx, t, seen, out));
                    return;
                }
                out.extend(tcx.adt_destructor(def.did()).map(|d| d.did));
                for f in def.all_fields() {
                    let t = f.ty(tcx, args).skip_norm_wip();
                    let t = tcx
                        .try_normalize_erasing_regions(
                            ty::TypingEnv::post_analysis(tcx, def.did()),
                            ty::Unnormalized::new_wip(t),
                        )
                        .unwrap_or(t);
                    go(cx, t, seen, out);
                }
            }
            ty::Tuple(ts) => ts.iter().for_each(|t| go(cx, t, seen, out)),
            ty::Array(t, _) | ty::Slice(t) => go(cx, *t, seen, out),
            ty::Closure(_, args) => args
                .as_closure()
                .upvar_tys()
                .iter()
                .for_each(|t| go(cx, t, seen, out)),
            ty::Coroutine(_, args) => args
                .as_coroutine()
                .upvar_tys()
                .iter()
                .for_each(|t| go(cx, t, seen, out)),
            _ => {}
        }
    }
    // (the lifetimes of the type are of no matter)
    let mut out = Vec::new();
    let t = cx.tcx.erase_and_anonymize_regions(t);
    go(cx, t, &mut HashSet::new(), &mut out);
    out
}

/// Whether a value of the type may hold a function: a pointer to one, a trait object, or a
/// type not known here.
pub(crate) fn may_hold<'tcx>(tcx: TyCtxt<'tcx>, t: ty::Ty<'tcx>, depth: usize) -> bool {
    match t.kind() {
        ty::Bool | ty::Char | ty::Int(_) | ty::Uint(_) | ty::Float(_) | ty::Str | ty::Never => {
            false
        }
        ty::Array(t, _) | ty::Slice(t) | ty::Ref(_, t, _) | ty::RawPtr(t, _) => {
            may_hold(tcx, *t, depth)
        }
        ty::Tuple(ts) => ts.iter().any(|t| may_hold(tcx, t, depth)),
        ty::Adt(def, args) if depth < 6 => def
            .all_fields()
            .any(|f| may_hold(tcx, f.ty(tcx, args).skip_norm_wip(), depth + 1)),
        _ => true,
    }
}

/// The implementations there are for each type.
struct Impls {
    of_type: HashMap<DefId, Vec<DefId>>,
}

impl Impls {
    fn of(tcx: TyCtxt<'_>) -> Impls {
        let mut of_type: HashMap<DefId, Vec<DefId>> = HashMap::new();
        for c in std::iter::once(LOCAL_CRATE).chain(tcx.crates(()).iter().copied()) {
            for i in tcx.trait_impls_in_crate(c) {
                if let Some(a) = tcx
                    .impl_opt_trait_ref(*i)
                    .and_then(|r| adt_of(r.skip_binder().self_ty()))
                {
                    of_type.entry(a).or_default().push(*i);
                }
            }
        }
        Impls { of_type }
    }
}

/// The functions of an implementation.
fn methods(tcx: TyCtxt<'_>, i: DefId) -> Vec<DefId> {
    tcx.associated_items(i)
        .in_definition_order()
        .filter(|a| a.is_fn())
        .map(|a| a.def_id)
        .collect()
}

/// What an item the public interface gives its users lets them run.
fn given(tcx: TyCtxt<'_>, impls: &Impls, d: DefId) -> Vec<DefId> {
    match tcx.def_kind(d) {
        DefKind::Struct | DefKind::Enum | DefKind::Union => tcx
            .inherent_impls(d)
            .iter()
            .chain(impls.of_type.get(&d).into_iter().flatten())
            .flat_map(|i| methods(tcx, *i))
            .filter(|m| tcx.trait_impl_of_assoc(*m).is_some() || tcx.visibility(*m).is_public())
            .collect(),
        // (a trait users implement: its methods with a body)
        DefKind::Trait => methods(tcx, d)
            .into_iter()
            .filter(|m| tcx.defaultness(*m).has_value())
            .collect(),
        k if k.is_fn_like() => vec![d],
        DefKind::Const | DefKind::Static { .. } => vec![d],
        _ => Vec::new(),
    }
}
