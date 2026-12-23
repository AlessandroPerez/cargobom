//! The walk from the entry points: reachable instances, statics and coercions (`Walker`, `Edges`).

use super::*;

/// Roots of the walk in a workspace member: `main`; for a library, its exported monomorphic
/// functions and exported statics; in any crate, what the linker keeps whatever calls it
/// (`#[no_mangle]`, `#[export_name]` functions, `#[used]` statics). Last, a library's generic
/// functions its users can call (not walked: only a caller has their type arguments).
#[allow(clippy::type_complexity)]
pub(super) fn roots(
    cx: &Cx<'_>,
) -> (
    Vec<Instance>,
    Vec<rustc_span::def_id::DefId>,
    Vec<rustc_span::def_id::DefId>,
) {
    use rustc_middle::middle::codegen_fn_attrs::CodegenFnAttrFlags as F;
    let tcx = cx.tcx;
    let vis = tcx.effective_visibilities(());
    let is_bin = rustc_public::entry_fn().is_some();
    let mut fns = Vec::new();
    if let Some(entry) = rustc_public::entry_fn()
        && let Ok(i) = Instance::try_from(entry)
    {
        fns.push(i);
        // and what the standard library runs with `main`'s result (`lang_start`, whose closure
        // reaches it through a pointer the walk does not follow): `report`, which prints an
        // `Err` with its `Debug`
        if let Some(r) = termination_report(tcx, rustc_internal::internal(tcx, entry.def_id())) {
            fns.push(r);
        }
    }
    for item in rustc_public::all_local_items() {
        if !matches!(item.kind(), ItemKind::Fn)
            || !item.has_body()
            || item.requires_monomorphization()
        {
            continue;
        }
        let did = rustc_internal::internal(tcx, item.def_id());
        let exported = !is_bin && did.as_local().is_some_and(|l| vis.is_exported(l));
        if (exported || tcx.codegen_fn_attrs(did).contains_extern_indicator())
            && let Ok(i) = Instance::try_from(item)
            && !fns.contains(&i)
        {
            fns.push(i);
        }
    }
    // a library: the non-generic functions its exported generic or inline functions call
    // (`pub fn hash(d: impl AsRef<[u8]>)` calling a private `fn inner(d: &[u8])`), which
    // every user of the library runs and rustc exports for them (`reachable_set`), and those
    // generic functions themselves
    let mut generic = Vec::new();
    let mut statics = Vec::new();
    if !is_bin {
        let reachable = tcx.reachable_set(());
        let mut extra: Vec<rustc_span::def_id::DefId> = tcx
            .hir_body_owners()
            .filter(|l| reachable.contains(l))
            .map(|l| l.to_def_id())
            .filter(|d| {
                matches!(
                    tcx.def_kind(*d),
                    rustc_hir::def::DefKind::Fn | rustc_hir::def::DefKind::AssocFn
                )
            })
            .collect();
        extra.sort_by_key(|d| def_hash(tcx, *d));
        for did in extra {
            let item = rustc_public::CrateItem(rustc_internal::stable(did));
            if !item.has_body() {
                continue;
            }
            if item.requires_monomorphization() {
                generic.push(did);
            } else if let Ok(i) = Instance::try_from(item)
                && !fns.contains(&i)
            {
                fns.push(i);
            }
        }
        let (callees, named) = generic_callees(cx, &generic);
        for i in callees {
            if !fns.contains(&i) {
                fns.push(i);
            }
        }
        statics = named;
    }
    // a binary also runs what its dependencies define for the standard library to call by
    // symbol (the allocator functions of a library's `#[global_allocator]`: the shipped
    // standard library has no MIR for most of the code that calls them)
    if is_bin {
        for &did in &cx.linked().std_symbols {
            if let Ok(i) = Instance::try_from(rustc_public::CrateItem(rustc_internal::stable(did)))
                && !fns.contains(&i)
            {
                fns.push(i);
            }
        }
    }
    // and, where the build links code that is not Rust's (a library a crate's build script
    // compiles and links statically), what its dependencies define under a symbol name of
    // their own (`#[no_mangle]`, `#[export_name]`): that code calls it by that name, and no
    // Rust code does (the C library secp256k1-sys builds reports an error through
    // `rustsecp256k1_v0_10_0_default_illegal_callback_fn`, which that crate defines; PQClean's
    // C under pqcrypto draws its randomness from `PQCRYPTO_RUST_randombytes`). Without such
    // code only a declaration reaches one (`defined_as`), and one nothing declares is not run
    let native = std::iter::once(rustc_span::def_id::LOCAL_CRATE)
        .chain(tcx.crates(()).iter().copied())
        .filter(|c| !cx.sysroot().contains(c))
        .any(|c| {
            tcx.native_libraries(c)
                .iter()
                .any(|l| l.kind.is_statically_included())
        });
    let mut named: Vec<rustc_span::def_id::DefId> = cx
        .linked()
        .named
        .values()
        .copied()
        .filter(|d| native && !d.is_local())
        .collect();
    named.sort_by_key(|d| def_hash(tcx, *d));
    for did in named {
        if let Ok(i) = Instance::try_from(rustc_public::CrateItem(rustc_internal::stable(did)))
            && !fns.contains(&i)
        {
            fns.push(i);
        }
    }
    for did in tcx.hir_body_owners().map(|d| d.to_def_id()) {
        if !matches!(tcx.def_kind(did), rustc_hir::def::DefKind::Static { .. })
            || tcx.is_foreign_item(did)
        {
            continue;
        }
        let attrs = tcx.codegen_fn_attrs(did);
        let exported = !is_bin && did.as_local().is_some_and(|l| vis.is_exported(l));
        if (exported
            || attrs.contains_extern_indicator()
            || attrs.flags.intersects(F::USED_COMPILER | F::USED_LINKER))
            && !statics.contains(&did)
        {
            statics.push(did);
        }
    }
    // (and its dependencies' `#[used]` statics, kept with their crates: constructors)
    if is_bin {
        statics.extend(cx.linked().used_statics.iter().copied());
    }
    (fns, statics, generic)
}
/// Bodies `generic_callees` reads at most.
const MAX_GENERIC_BODIES: usize = 50_000;

/// What a library's generic functions run whatever their type arguments: the calls in them
/// whose callee and arguments are all known (`self.cipher.decrypt(..)`, a function of ssh-cipher,
/// in ssh-key's `PrivateKey::decrypt(&self, password: impl AsRef<[u8]>)`) and the function items
/// they pass on, which every instance a user makes calls; `reachable_set` names only the
/// library's own. A call whose arguments are the caller's types is followed into the callee's
/// generic body, as are the closures and `async` bodies built, outside the standard library; a
/// trait method called on a type parameter has no body to follow (its type is the caller's).
/// With them the statics those bodies name, whose values may hold more (the closure of a
/// `LazyLock`).
fn generic_callees(
    cx: &Cx<'_>,
    generic: &[rustc_span::def_id::DefId],
) -> (Vec<Instance>, Vec<rustc_span::def_id::DefId>) {
    use rustc_middle::mir::visit::Visitor;
    use rustc_middle::{mir, ty};
    use rustc_span::def_id::DefId;
    struct V<'tcx> {
        calls: Vec<(DefId, ty::GenericArgsRef<'tcx>)>,
        bodies: Vec<DefId>,
        pointers: Vec<mir::Const<'tcx>>,
        statics: Vec<DefId>,
    }
    impl<'tcx> Visitor<'tcx> for V<'tcx> {
        fn visit_const_operand(&mut self, c: &mir::ConstOperand<'tcx>, _: mir::Location) {
            if let ty::FnDef(def, args) = *c.const_.ty().kind() {
                self.calls.push((def, args.skip_binder()));
            } else {
                self.pointers.push(c.const_);
            }
        }
        fn visit_rvalue(&mut self, r: &mir::Rvalue<'tcx>, l: mir::Location) {
            if let mir::Rvalue::ThreadLocalRef(d) = r {
                self.statics.push(*d);
            }
            if let mir::Rvalue::Aggregate(k, _) = r
                && let mir::AggregateKind::Closure(def, _)
                | mir::AggregateKind::Coroutine(def, _)
                | mir::AggregateKind::CoroutineClosure(def, _) = **k
            {
                self.bodies.push(def);
            }
            self.super_rvalue(r, l);
        }
    }
    let tcx = cx.tcx;
    let std = |d: DefId| cx.std_crate(d.krate);
    let env = ty::TypingEnv::fully_monomorphized();
    let mut seen: HashSet<DefId> = generic.iter().copied().collect();
    let mut queue: VecDeque<DefId> = generic.iter().copied().collect();
    let mut out = Vec::new();
    let mut statics: Vec<DefId> = Vec::new();
    while let Some(did) = queue.pop_front() {
        // (a dependency's closure has no MIR of its own to read)
        if seen.len() > MAX_GENERIC_BODIES
            || !tcx.is_mir_available(did)
            || tcx.is_closure_like(did) && !did.is_local()
        {
            continue;
        }
        let mut v = V {
            calls: Vec::new(),
            bodies: Vec::new(),
            pointers: Vec::new(),
            statics: Vec::new(),
        };
        v.visit_body(tcx.optimized_mir(did));
        // (a static is a pointer to it, in the code that names it or in a constant's value)
        for c in v.pointers {
            let value = match c {
                mir::Const::Val(..) => Some(c),
                mir::Const::Unevaluated(u, t)
                    if !u.args.has_non_region_param()
                        && (t.is_any_ptr() || crate::library::may_hold(tcx, t, 0)) =>
                {
                    c.eval(tcx, env, rustc_span::DUMMY_SP)
                        .ok()
                        .map(|v| mir::Const::Val(v, t))
                }
                _ => None,
            };
            if let Some(c) = value
                && let ConstantKind::Allocated(a) = rustc_internal::stable(c).kind()
            {
                let mut found = Vec::new();
                alloc_statics(a, &mut found, &mut HashSet::new(), 0);
                v.statics.extend(
                    found
                        .iter()
                        .map(|s| rustc_internal::internal(tcx, s.def_id())),
                );
            }
        }
        statics.extend(
            v.statics
                .into_iter()
                .filter(|d| !std(*d) && !tcx.is_foreign_item(*d)),
        );
        for b in v.bodies {
            if seen.insert(b) {
                queue.push_back(b);
            }
        }
        for (def, args) in v.calls {
            if std(def) {
                continue;
            }
            if args.has_non_region_param() {
                if seen.insert(def) {
                    queue.push_back(def);
                }
                continue;
            }
            let args = tcx.normalize_erasing_regions(env, ty::Unnormalized::new_wip(args));
            if let Ok(Some(i)) = ty::Instance::try_resolve(tcx, env, def, args)
                && matches!(i.def, ty::InstanceKind::Item(_))
                && !std(i.def_id())
            {
                out.push(rustc_internal::stable(i));
            }
        }
    }
    out.sort_by_key(|i| i.mangled_name());
    out.dedup();
    statics.sort_by_key(|d| def_hash(tcx, *d));
    statics.dedup();
    (out, statics)
}
/// `<T as std::process::Termination>::report` for the result type `T` of the entry function.
fn termination_report(tcx: TyCtxt<'_>, main: rustc_span::def_id::DefId) -> Option<Instance> {
    use rustc_middle::ty;
    let term = tcx.lang_items().termination()?;
    let report = tcx
        .associated_item_def_ids(term)
        .iter()
        .copied()
        .find(|d| tcx.item_name(*d).as_str() == "report")?;
    let ret = tcx
        .fn_sig(main)
        .instantiate_identity()
        .skip_binder()
        .output();
    let env = ty::TypingEnv::fully_monomorphized();
    let ret = tcx.normalize_erasing_regions(env, ty::Unnormalized::new_wip(ret));
    let args = tcx.mk_args(&[ret.into()]);
    let i = ty::Instance::try_resolve(tcx, env, report, args).ok()??;
    Some(rustc_internal::stable(i))
}
/// The edge by which code of `inst`, at `span`, leads to `callee`, as the facts say it.
pub(super) fn step_of(
    tcx: TyCtxt<'_>,
    callee: &Instance,
    inst: Instance,
    span: Span,
    edge: Edge,
) -> From {
    let internal = crate::names::named_span(
        tcx,
        rustc_internal::internal(tcx, span),
        rustc_internal::internal(tcx, callee.def.def_id()),
    );
    step_from(tcx, inst, internal, edge)
}
/// The same, at the place the code there names what it leads to.
pub(super) fn step_from(
    tcx: TyCtxt<'_>,
    inst: Instance,
    internal: rustc_span::Span,
    edge: Edge,
) -> From {
    let (loc, expansion) = locate(tcx, internal);
    // the text of the function named at the call (`decrypt::aes_ctr::<Aes128Ctr>`: the span is
    // the callee's); none for a call through a value (the span is the call's)
    let text = callee_span(tcx, internal)
        .is_none()
        .then(|| span_text(tcx, internal))
        .flatten();
    From {
        inst,
        loc,
        text,
        edge,
        expansion,
        head: cited_head(tcx, internal),
        mark: cited_mark(tcx, internal),
    }
}
impl<'a, 'tcx> Walker<'a, 'tcx> {
    pub(super) fn new(cx: &'a mut Cx<'tcx>) -> Self {
        let limit = std::env::var("RCBOM_MAX_INSTANCES")
            .ok()
            .and_then(|v| v.parse().ok())
            // (a guard against a walk that never ends, not a budget: atuin's binary walks
            // 400,000 instances)
            .unwrap_or(2_000_000);
        Walker {
            cx,
            queue: VecDeque::new(),
            seen: HashSet::new(),
            usage_seen: HashSet::new(),
            usage_statics: HashSet::new(),
            crates: BTreeSet::new(),
            parent: HashMap::new(),
            body_spans: HashMap::new(),
            statics: BTreeSet::new(),
            static_refs: Vec::new(),
            static_seen: HashSet::new(),
            sites: Vec::new(),
            boundary: Vec::new(),
            value_edges: Vec::new(),
            folded: Vec::new(),
            held: HashMap::new(),
            holders_seen: HashSet::new(),
            callers: HashMap::new(),
            fns: Vec::new(),
            paths: Vec::new(),
            shims: Vec::new(),
            coercions: BTreeMap::new(),
            coercion_types: BTreeMap::new(),
            dyn_used: HashSet::new(),
            pending: HashMap::new(),
            dyn_cache: HashMap::new(),
            std_anchors: HashMap::new(),
            limit,
            asked: std::env::var_os(rcbom_facts::ADVISORIES_ENV).is_some(),
            how: HashMap::new(),
            how_static: HashMap::new(),
            vtable_only: HashSet::new(),
            static_defs: HashSet::new(),
        }
    }

    pub(super) fn run(
        &mut self,
        roots: Vec<Instance>,
        static_roots: Vec<rustc_span::def_id::DefId>,
    ) -> Reach {
        for root in roots {
            // (a trait object a root takes or returns: its caller, not walked, may call it)
            let tcx = self.cx.tcx;
            let i = rustc_internal::internal(tcx, root);
            if !tcx.is_closure_like(i.def_id()) {
                let sig = tcx
                    .fn_sig(i.def_id())
                    .instantiate(tcx, i.args)
                    .skip_binder();
                for t in sig.inputs_and_output {
                    self.use_dyn(t);
                }
            }
            self.enqueue(root, None);
        }
        for s in static_roots {
            self.reach_static(s, None);
        }
        let mut truncated = false;
        let mut usage_complete = true;
        while let Some((inst, usage)) = self.queue.pop_front() {
            if self.seen.len() > self.limit {
                truncated = true;
                break;
            }
            if usage && self.usage_seen.len() > self.limit {
                usage_complete = false;
                continue;
            }
            if catch_unwind(AssertUnwindSafe(|| self.visit(inst, usage))).is_err() {
                self.cx.errors += 1;
            }
        }
        let mut statics: Vec<DefRef> = std::mem::take(&mut self.static_refs);
        statics.sort_by(|a, b| a.id.cmp(&b.id));
        statics.dedup_by(|a, b| a.id == b.id);
        let mut fns = std::mem::take(&mut self.fns);
        fns.sort();
        fns.dedup();
        let mut paths = std::mem::take(&mut self.paths);
        paths.sort();
        paths.dedup();
        let mut shims = std::mem::take(&mut self.shims);
        shims.sort();
        shims.dedup();
        // whose code each call runs for; one per position, callee and that (a generic
        // function's instances call alike)
        let mut memo = HashMap::new();
        let mut boundary: Vec<rcbom_facts::BoundaryEdge> = std::mem::take(&mut self.boundary)
            .into_iter()
            .map(|(inst, mut e)| {
                e.on_behalf = self.behalf(inst, &mut memo, 0);
                e
            })
            .collect();
        boundary.extend(self.std_edges(&mut memo));
        boundary.extend(std::mem::take(&mut self.value_edges));
        boundary.sort_by(|a, b| {
            (&a.span, &a.callee.path, &a.owner.id).cmp(&(&b.span, &b.callee.path, &b.owner.id))
        });
        boundary.dedup_by(|a, b| {
            a.span == b.span
                && a.callee.path == b.callee.path
                && a.on_behalf == b.on_behalf
                && a.call == b.call
        });
        let uncalled = self.uncalled();
        let folded = self.folded(&uncalled);
        let tcx = self.cx.tcx;
        let crates = self
            .crates
            .iter()
            .filter(|c| !self.cx.local.contains(c))
            .map(|c| crate_ref(tcx, c.as_def_id()))
            .collect();
        Reach {
            artifact: String::new(),
            instances: self.seen.len(),
            truncated,
            statics,
            fns,
            paths,
            shims,
            uncalled,
            folded,
            generic: Vec::new(),
            crates,
            crates_complete: !truncated && usage_complete,
            points_to: None,
            boundary,
            advisories: Vec::new(),
            results: Vec::new(),
        }
    }

    /// What only the methods of trait objects nothing uses reach (those still pending when the
    /// walk ends): their symbols (`Reach::uncalled`). They are followed as the walk follows
    /// code that is not the program's, every coercion's methods at once: this says what a
    /// vtable keeps in the binary, not what runs.
    fn uncalled(&mut self) -> Vec<String> {
        let starts: Vec<Instance> = self
            .pending
            .values()
            .flatten()
            .map(|(callee, ..)| *callee)
            .collect();
        let (names, defs) = self.beside(starts, &HashSet::new(), false);
        self.vtable_only = defs;
        names
    }

    /// What only code behind a branch on a constant reaches, from the walked bodies' own such
    /// branches on (`Reach::folded`): what a build without optimisation compiles of them, so
    /// every block of each, the dead ones too.
    fn folded(&mut self, uncalled: &[String]) -> Vec<String> {
        let starts = std::mem::take(&mut self.folded);
        let known: HashSet<&str> = uncalled.iter().map(String::as_str).collect();
        self.beside(starts, &known, true).0
    }

    /// The symbols of the instances `starts` reach that the walk did not, nor `known` holds:
    /// followed as code that is not the program's (every coercion's methods at once), in
    /// their live blocks, or in all of them (`whole`). With them, the functions they are
    /// instances of, for `advisories`.
    fn beside(
        &mut self,
        starts: Vec<Instance>,
        known: &HashSet<&str>,
        whole: bool,
    ) -> (Vec<String>, HashSet<Instance>) {
        let mut stack = starts;
        let mut seen: HashSet<Instance> = HashSet::new();
        let mut out = Vec::new();
        while let Some(inst) = stack.pop() {
            if matches!(
                inst.kind,
                InstanceKind::Virtual { .. }
                    | InstanceKind::Intrinsic
                    | InstanceKind::LlvmIntrinsic
            ) || self.seen.contains(&inst)
                || self.usage_seen.contains(&inst)
                || seen.len() > self.limit
                || !seen.insert(inst)
            {
                continue;
            }
            let name = inst.mangled_name();
            if !known.contains(name.as_str()) {
                out.push(name);
            }
            let body = inst
                .body()
                .map(|b| if whole { b } else { live_body(self.cx.tcx, &b) });
            let found = match body {
                Some(body) => self.callees_of(inst, &body),
                // (a declaration: the function the build defines under its symbol)
                None => {
                    let tcx = self.cx.tcx;
                    let did = rustc_internal::internal(tcx, inst.def.def_id());
                    self.cx
                        .defined_as(did)
                        .and_then(|def| {
                            Instance::try_from(rustc_public::CrateItem(rustc_internal::stable(def)))
                                .ok()
                        })
                        .into_iter()
                        .collect()
                }
            };
            stack.extend(found);
        }
        out.sort();
        (out, seen)
    }

    /// The instances the code of `body`, a body of `inst`, calls, builds or names, read as code
    /// that is not the program's is (every coercion's methods at once).
    fn callees_of(&self, inst: Instance, body: &Body) -> Vec<Instance> {
        let tcx = self.cx.tcx;
        let sysroot = self.cx.sysroot().clone();
        catch_unwind(AssertUnwindSafe(|| {
            let did = rustc_internal::internal(tcx, inst.def.def_id());
            let mut edges = Edges {
                tcx,
                body,
                found: Vec::new(),
                values: Vec::new(),
                built: HashMap::new(),
                coerced: Vec::new(),
                cur: None,
                unconvertible: has_unconvertible(tcx, body),
                errors: 0,
                dest: None,
                program: false,
                deferred: Vec::new(),
                used: Vec::new(),
                calls: Vec::new(),
                std_calls: Vec::new(),
                // (the name alone: compared with a called crate's, `visit_terminator`)
                own: tcx.crate_name(did.krate).to_string(),
                sysroot,
            };
            edges.visit_body(body);
            edges.found.into_iter().map(|(i, ..)| i).collect()
        }))
        .unwrap_or_default()
    }

    pub(super) fn enqueue(&mut self, inst: Instance, from: Option<From>) {
        if matches!(
            inst.kind,
            InstanceKind::Virtual { .. } | InstanceKind::Intrinsic | InstanceKind::LlvmIntrinsic
        ) {
            return;
        }
        if let Some(from) = &from {
            self.came(inst, || How::Call);
            let c = self.callers.entry(inst).or_default();
            if !c.contains(&from.inst) {
                c.push(from.inst);
            }
        }
        if self.seen.insert(inst) {
            if let Some(f) = from {
                self.parent.insert(inst, f);
            }
            self.queue.push_back((inst, false));
        }
    }

    /// Where the run asks about advisories: how the walk comes to an instance, if this is the
    /// first time (before it is queued).
    fn came(&mut self, inst: Instance, how: impl FnOnce() -> How) {
        if self.asked && !self.seen.contains(&inst) && !self.usage_seen.contains(&inst) {
            self.how.entry(inst).or_insert_with(how);
        }
    }

    /// The same of a static.
    fn came_static(&mut self, did: rustc_span::def_id::DefId, how: How) {
        if self.asked && !self.static_defs.contains(&did) {
            self.how_static.entry(did).or_insert(how);
        }
    }

    /// Whose code an instance runs for (`BoundaryEdge::on_behalf`): an algorithm's, when it is
    /// an algorithm crate's or a crate implementing one, or is reached only from such code
    /// (p384's `Scalar::random`, from elliptic-curve's `SecretKey::random`); a crypto package's,
    /// when it is one's or is reached only from crypto code (nom's parser run on age's closure).
    /// Code a root or the program reaches, or a cycle, runs for the program.
    fn behalf(
        &self,
        inst: Instance,
        memo: &mut HashMap<Instance, Option<rcbom_facts::Behalf>>,
        depth: usize,
    ) -> Option<rcbom_facts::Behalf> {
        use rcbom_facts::Behalf;
        if let Some(b) = memo.get(&inst) {
            return *b;
        }
        let tcx = self.cx.tcx;
        let krate = rustc_internal::internal(tcx, inst.def.def_id()).krate;
        // the program's own code is the program's, whatever calls it (a function handed to
        // ring's `agree_ephemeral` as its key derivation)
        if self.cx.local.contains(&krate) {
            memo.insert(inst, None);
            return None;
        }
        if self.cx.stop_crate(krate) || self.cx.impl_crate(krate) {
            memo.insert(inst, Some(Behalf::Algorithm));
            return Some(Behalf::Algorithm);
        }
        let own = self.cx.kb_crate(krate).then_some(Behalf::Package);
        // what reaches it, on every way (a cycle is the program's until shown otherwise)
        memo.insert(inst, own);
        let callers = self.callers.get(&inst).cloned().unwrap_or_default();
        let mut reached = (!callers.is_empty() && depth <= 32).then_some(Behalf::Algorithm);
        for c in &callers {
            match (self.behalf(*c, memo, depth + 1), reached) {
                (None, _) => {
                    reached = None;
                    break;
                }
                (Some(Behalf::Package), Some(_)) => reached = Some(Behalf::Package),
                _ => {}
            }
        }
        let b = match (reached, own) {
            (Some(Behalf::Algorithm), _) => Some(Behalf::Algorithm),
            (_, Some(b)) => Some(b),
            (r, None) => r,
        };
        memo.insert(inst, b);
        b
    }

    /// The calls the standard library's walked code makes into the crypto set, whose bodies
    /// have no source positions: each is the walked code's call into the standard library that
    /// leads there, through standard-library code only (`none.unwrap_or_default()` running
    /// orion's `SecretKey::default`, cited at `unwrap_or_default`).
    fn std_edges(
        &self,
        memo: &mut HashMap<Instance, Option<rcbom_facts::Behalf>>,
    ) -> Vec<rcbom_facts::BoundaryEdge> {
        let tcx = self.cx.tcx;
        // (or a wrapper crate's, `[semantics] wrappers`: its calls into the crypto set are
        // its caller's too, `Uuid::new_v4()` running `rand::random`)
        let std_like = |i: &Instance| {
            let k = rustc_internal::internal(tcx, i.def.def_id()).krate;
            matches!(i.kind, InstanceKind::Shim)
                || self.cx.std_crate(k)
                || origins::wrapper_crate(tcx.crate_name(k).as_str())
        };
        let mut out = Vec::new();
        let mut callees: Vec<&Instance> = self.seen.iter().collect();
        callees.sort_by_key(|i| i.mangled_name());
        for c in callees {
            let did = rustc_internal::internal(tcx, c.def.def_id());
            if matches!(c.kind, InstanceKind::Shim) || !self.cx.kb_crate(did.krate) {
                continue;
            }
            let mut stack: Vec<Instance> = self
                .callers
                .get(c)
                .into_iter()
                .flatten()
                .filter(|i| std_like(i))
                .copied()
                .collect();
            let mut visited = HashSet::new();
            while let Some(s) = stack.pop() {
                if !visited.insert(s) {
                    continue;
                }
                for a in self.std_anchors.get(&s).into_iter().flatten() {
                    let own = rustc_internal::internal(tcx, a.caller.def.def_id()).krate;
                    if own == did.krate {
                        continue;
                    }
                    let trait_path = tcx
                        .trait_of_assoc(did)
                        .or_else(|| tcx.trait_impl_of_assoc(did).map(|i| tcx.impl_trait_id(i)))
                        .map(|t| path_of(tcx, t));
                    out.push(rcbom_facts::BoundaryEdge {
                        owner: a.owner.clone(),
                        span: a.loc.clone(),
                        callee: def_ref_internal(tcx, did),
                        trait_path,
                        coroutine: tcx.is_coroutine(did),
                        types: adt_paths(tcx, rustc_internal::internal(tcx, c).args),
                        through_value: a.values.contains(&did),
                        value: false,
                        holder: None,
                        held_in: None,
                        on_behalf: self.behalf(a.caller, memo, 0),
                        call: a.call.clone(),
                        text: a.text.clone(),
                        line_text: a.line_text.clone(),
                        expansion: a.expansion.clone(),
                        std_entry: a.call.as_ref().map(|c| c.named.clone()),
                        self_ty: self_tree(tcx, did, rustc_internal::internal(tcx, c).args),
                        owner_at: crate::names::item_at(
                            tcx,
                            rustc_internal::internal(tcx, a.caller.def.def_id()),
                            self.body_spans
                                .get(&a.caller)
                                .map(|s| rustc_internal::internal(tcx, *s)),
                        ),
                        input_of: Vec::new(),
                    });
                }
                for p in self.callers.get(&s).into_iter().flatten() {
                    if std_like(p) {
                        stack.push(*p);
                    }
                }
            }
        }
        out
    }

    /// Enqueues an instance a stop crate's code calls, walked for usage only: standard-library
    /// code only when instantiated with other crates' types (`Iterator::map` over its closure).
    pub(super) fn enqueue_usage(&mut self, inst: Instance) {
        if matches!(
            inst.kind,
            InstanceKind::Virtual { .. } | InstanceKind::Intrinsic | InstanceKind::LlvmIntrinsic
        ) || self.seen.contains(&inst)
        {
            return;
        }
        let tcx = self.cx.tcx;
        let i = rustc_internal::internal(tcx, inst);
        let std_crate = |did: rustc_span::def_id::DefId| self.cx.std_crate(did.krate);
        if std_crate(i.def_id())
            && !i.args.iter().any(|a| {
                a.walk().any(|g| {
                    g.as_type().is_some_and(|t| match t.kind() {
                        rustc_middle::ty::Adt(adt, _) => !std_crate(adt.did()),
                        rustc_middle::ty::Closure(d, _)
                        | rustc_middle::ty::Coroutine(d, _)
                        | rustc_middle::ty::FnDef(d, _) => !std_crate(*d),
                        _ => false,
                    })
                })
            })
        {
            return;
        }
        if self.usage_seen.insert(inst) {
            self.queue.push_back((inst, true));
        }
    }

    /// A static a stop crate's code refers to: the functions its value points at run too.
    pub(super) fn usage_static(&mut self, did: rustc_span::def_id::DefId) {
        let tcx = self.cx.tcx;
        if !self.usage_statics.insert(did) || tcx.is_foreign_item(did) {
            return;
        }
        self.static_defs.insert(did);
        self.crates.insert(did.krate);
        let Ok(s) = rustc_public::mir::mono::StaticDef::try_from(rustc_public::CrateItem(
            rustc_internal::stable(did),
        )) else {
            return;
        };
        let Some(a) = catch_unwind(AssertUnwindSafe(|| s.eval_initializer().ok()))
            .ok()
            .flatten()
        else {
            return;
        };
        let mut found = Vec::new();
        let mut nested = Vec::new();
        alloc_callees(tcx, &a, &mut found, &mut nested, &mut Vec::new(), 0);
        for i in found {
            self.came(i, || How::Value(did));
            self.enqueue_usage(i);
        }
        for n in nested {
            let n = rustc_internal::internal(tcx, n.def_id());
            self.came_static(n, How::Value(did));
            self.usage_static(n);
        }
    }

    pub(super) fn via(&self, inst: Instance) -> Vec<ViaStep> {
        let mut out = Vec::new();
        let mut cur = inst;
        while let Some(from) = self.parent.get(&cur) {
            // only generic instantiations need the chain to explain their arguments
            if cur.args().0.is_empty() || out.len() >= 4 {
                break;
            }
            out.push(self.via_step(from));
            cur = from.inst;
        }
        out
    }

    /// An edge as the facts write it.
    pub(super) fn via_step(&self, from: &From) -> ViaStep {
        let p = &from.inst;
        ViaStep {
            caller: instance_name(self.cx.tcx, p),
            span: from.loc.clone(),
            text: from.text.clone(),
            edge: Some(from.edge.clone()),
            expansion: from.expansion.clone(),
            caller_at: crate::names::item_at(
                self.cx.tcx,
                rustc_internal::internal(self.cx.tcx, p.def.def_id()),
                self.body_spans
                    .get(p)
                    .map(|s| rustc_internal::internal(self.cx.tcx, *s)),
            ),
            head: from.head.clone(),
            mark: from.mark.clone(),
        }
    }

    /// Code outside the stop crates and the standard library, or standard-library code
    /// instantiated with such code (`Iterator::map` over the user's closure): what a stop crate
    /// calls back.
    pub(super) fn calls_back(&self, callee: &Instance) -> bool {
        let tcx = self.cx.tcx;
        // a stop crate's own dependencies are its implementation (curve25519-dalek under
        // ed25519-dalek), not code it calls back
        let foreign = |did: rustc_span::def_id::DefId| {
            !self.cx.stop_crate(did.krate)
                && !self.cx.std_crate(did.krate)
                && !self.cx.impl_crate(did.krate)
        };
        let i = rustc_internal::internal(tcx, callee);
        if foreign(i.def_id()) {
            return true;
        }
        // a stop-crate or std function instantiated with user code (ring's `agree_ephemeral`
        // hands the user's closure to its internal `agree_ephemeral_`)
        i.args.iter().any(|a| {
            a.walk().any(|g| {
                g.as_type().is_some_and(|t| match t.kind() {
                    rustc_middle::ty::Adt(adt, _) => foreign(adt.did()),
                    rustc_middle::ty::Closure(d, _)
                    | rustc_middle::ty::Coroutine(d, _)
                    | rustc_middle::ty::FnDef(d, _) => foreign(*d),
                    _ => false,
                })
            })
        })
    }

    /// `usage`: walked only to learn which crates run (code a stop crate calls).
    pub(super) fn visit(&mut self, inst: Instance, usage: bool) {
        let did = rustc_internal::internal(self.cx.tcx, inst.def.def_id());
        self.crates.insert(did.krate);
        // Not `inst.has_body()`: in this rustc_public it asks about the instance's *def*, which
        // for a shim (`<closure as FnOnce>::call_once` behind a `dyn FnOnce`, as in every
        // `thread::spawn`) is a trait method without a body. `body()` checks the instance.
        let full = inst.body();
        // (what only its branches on constants lead to: `folded`)
        let live = full
            .as_ref()
            .map(|b| live_blocks(self.cx.tcx, b))
            .unwrap_or_default();
        if let Some(b) = &full
            && live.iter().any(|l| !l)
        {
            let dead = kept(b, &live, false);
            let found = self.callees_of(inst, &dead);
            self.folded.extend(found);
        }
        let Some(body) = full.map(|b| kept(&b, &live, true)) else {
            // a declaration (`extern` block's): what runs is the function a crate of the build
            // defines under its symbol name (the allocator functions of a dependency's
            // `#[global_allocator]`, a `#[no_mangle]` function declared `extern "C"` elsewhere)
            if let Some(def) = self.cx.defined_as(did)
                && let Ok(i) =
                    Instance::try_from(rustc_public::CrateItem(rustc_internal::stable(def)))
            {
                // (as the declaration was come to)
                let how = self.how.get(&inst).cloned();
                if usage {
                    if let Some(how) = how {
                        self.came(i, || how);
                    }
                    self.enqueue_usage(i);
                } else {
                    let from = self.parent.get(&inst).cloned();
                    if let (None, Some(how)) = (&from, how) {
                        self.came(i, || how);
                    }
                    self.enqueue(i, from);
                }
            }
            return;
        };
        self.body_spans.insert(inst, body.span);
        let stop = self.cx.stop_crate(did.krate);
        let shim = matches!(inst.kind, InstanceKind::Shim);
        let program = !usage
            && !stop
            && !shim
            && !self.cx.std_crate(did.krate)
            && !self.cx.impl_crate(did.krate);
        let mut edges = Edges {
            tcx: self.cx.tcx,
            body: &body,
            found: Vec::new(),
            values: Vec::new(),
            built: HashMap::new(),
            coerced: Vec::new(),
            cur: None,
            unconvertible: has_unconvertible(self.cx.tcx, &body),
            errors: 0,
            dest: None,
            program,
            deferred: Vec::new(),
            used: Vec::new(),
            calls: Vec::new(),
            std_calls: Vec::new(),
            // (the name alone: compared with a called crate's, `visit_terminator`)
            own: self.cx.tcx.crate_name(did.krate).to_string(),
            sysroot: self.cx.sysroot().clone(),
        };
        edges.visit_body(&body);
        self.cx.errors += edges.errors;
        for (c, span, in_const) in std::mem::take(&mut edges.coerced) {
            // a vtable in a named constant's value (`KP.alg()` with `const KP: &dyn Konst =
            // &K1`): the coercion is written at the constant's item
            let tcx = self.cx.tcx;
            let item = in_const
                .then(|| const_item_at(tcx, did, rustc_internal::internal(tcx, span)))
                .flatten();
            let at = match item {
                Some(k) => crate::names::place(tcx, tcx.def_span(k)),
                None => crate::names::place(tcx, rustc_internal::internal(tcx, span)),
            };
            self.coerced(c, (at.0.line > 0).then_some(at), false);
        }
        // RCBOM_DEBUG_WALK=<substring>: print the edges out of matching instances
        let debug = std::env::var("RCBOM_DEBUG_WALK")
            .ok()
            .filter(|d| inst.name().contains(d.as_str()));
        if debug.is_some() {
            eprintln!("rcbom-walk: {} ({:?})", inst.name(), inst.kind);
        }
        if !usage
            && !stop
            && let Some(p) = self.cx.pta.as_mut()
        {
            p.add_body(self.cx.tcx, inst, &body);
        }
        // a shim's body is the compiler's (a `dyn` method behind a function pointer, drop glue,
        // `<closure as FnOnce>::call_once`): what it calls is walked, but none of it is code
        // written at the span it carries (the trait method's declaration); its symbol is kept
        // for the check against the linker (`Reach::shims`)
        if shim && !usage && !stop {
            self.shims.push(inst.mangled_name());
        }
        if usage {
            let mut v = AllocStatics(Vec::new());
            v.visit_body(&body);
            for (s, span) in v.0 {
                let s = rustc_internal::internal(self.cx.tcx, s.def_id());
                self.came_static(s, How::Usage(inst, span, Edge::Static));
                self.usage_static(s);
            }
        } else if !stop && !shim {
            let owner = fn_owner(self.cx, &inst);
            self.fns.push(owner.id.clone());
            self.paths.push(path_of(self.cx.tcx, did));
            // an instance whose summaries the links record under its own name (a trait's
            // default body for a type, `<app::Legacy as app::Pick>::alg`)
            if let Some(n) =
                origins::body_name(self.cx.tcx, rustc_internal::internal(self.cx.tcx, inst))
                && n != path_of(self.cx.tcx, did)
            {
                self.paths.push(n);
            }
            let item = matches!(inst.kind, InstanceKind::Item);
            if item {
                // a generic fn's per-item sites are owned by its def-path hash
                self.fns.push(def_hash(self.cx.tcx, did));
            }
            let via = self.via(inst);
            // A monomorphic function is scanned in its item body, as the per-item scan does:
            // the types are the same, and the instance body has its named consts evaluated away
            // (`SSH_ED25519_RECIPIENT_KEY_LABEL` would read as a literal). The statics it
            // reaches are still taken from the instance body, where a const pointing at a static
            // has become that pointer.
            let generic =
                item && rustc_public::CrateItem(inst.def.def_id()).requires_monomorphization();
            let item_body = (item && !generic)
                .then(|| rustc_public::CrateItem(inst.def.def_id()).body())
                .flatten()
                .map(|b| live_body(self.cx.tcx, &b));
            let mut sites = Vec::new();
            let scanned = item_body.as_ref().unwrap_or(&body);
            // A generic instance (or a closure) must be scanned in its instance body, where the
            // types are concrete; its constants are named in the item's MIR at the same span.
            let inst_args = rustc_internal::internal(self.cx.tcx, inst).args;
            let lookup = (item && generic).then_some((did, inst_args));
            let mut sc = Scanner::new(
                self.cx,
                scanned,
                Some(did),
                owner.clone(),
                Tier::Reachable,
                via.clone(),
                &mut sites,
                lookup,
            );
            sc.visit_body(scanned);
            self.boundary.extend(
                std::mem::take(&mut sc.boundary)
                    .into_iter()
                    .map(|e| (inst, e)),
            );
            let mut statics = AllocStatics(Vec::new());
            statics.visit_body(&body);
            if item {
                let args = rustc_internal::internal(self.cx.tcx, inst).args;
                let named = statics::fn_named(self.cx, did, Some(args));
                sites.extend(statics::data_sites(
                    self.cx,
                    did,
                    &named,
                    &owner,
                    Tier::Reachable,
                    &via,
                ));
                // (the functions another crate's static or constant named here holds)
                self.holder_edges(did, &named, 0);
            }
            self.sites.extend(sites);
            for (s, span) in statics.0 {
                let how = How::Usage(inst, span, Edge::Static);
                self.reach_static(rustc_internal::internal(self.cx.tcx, s.def_id()), Some(how));
            }
            // its calls into the standard library, where the calls that code makes into the
            // crypto set are cited (`std_edges`)
            let tcx = self.cx.tcx;
            for (callee, span, call) in std::mem::take(&mut edges.std_calls) {
                let internal = rustc_internal::internal(tcx, span);
                let internal = match derive_site(tcx, did) {
                    Some(d) if !internal.from_expansion() => d,
                    _ => internal,
                };
                let (loc, expansion) = locate(tcx, internal);
                if loc.line == 0 {
                    continue;
                }
                let mut values = Vec::new();
                for a in rustc_internal::internal(tcx, callee).args.iter() {
                    for g in a.walk() {
                        // (by the function it runs: `SecretKey::default` names `Default::default`)
                        if let Some(t) = g.as_type()
                            && let rustc_middle::ty::FnDef(d, args) = *t.kind()
                        {
                            let runs = rustc_middle::ty::Instance::try_resolve(
                                tcx,
                                rustc_middle::ty::TypingEnv::fully_monomorphized(),
                                d,
                                args.skip_binder(),
                            )
                            .ok()
                            .flatten()
                            .map(|i| i.def_id());
                            for d in std::iter::once(d).chain(runs) {
                                if !values.contains(&d) {
                                    values.push(d);
                                }
                            }
                        }
                    }
                }
                let anchors = self.std_anchors.entry(callee).or_default();
                if anchors.iter().any(|a| a.call == call && a.loc == loc) {
                    continue;
                }
                anchors.push(Anchor {
                    caller: inst,
                    owner: owner.clone(),
                    loc,
                    expansion,
                    text: span_text(tcx, internal),
                    line_text: line_text(tcx, internal),
                    call,
                    values,
                });
            }
        }
        // the trait objects this body uses: called through one (anywhere walked); handed by the
        // program's code to code not walked as the program's (the standard library's, a stop
        // crate's, through a pointer), or returned by it, where it may be called
        let tcx = self.cx.tcx;
        let mut used: Vec<rustc_middle::ty::Ty<'tcx>> = Vec::new();
        for (callee, tys) in std::mem::take(&mut edges.calls) {
            let virtual_call =
                callee.is_some_and(|c| matches!(c.kind, InstanceKind::Virtual { .. }));
            let handed = program
                && callee.is_none_or(|c| {
                    let d = rustc_internal::internal(tcx, c.def.def_id());
                    !drops_only(tcx, d)
                        && (self.cx.std_crate(d.krate)
                            || self.cx.stop_crate(d.krate)
                            || self.cx.impl_crate(d.krate)
                            || tcx.is_foreign_item(d))
                });
            if virtual_call {
                used.extend(tys.first().map(|t| rustc_internal::internal(tcx, *t)));
            } else if handed {
                used.extend(tys.iter().map(|t| rustc_internal::internal(tcx, *t)));
            }
        }
        if program && let Some(r) = body.locals().first() {
            used.push(rustc_internal::internal(tcx, r.ty));
        }
        let mut newly: Vec<String> = std::mem::take(&mut edges.used)
            .into_iter()
            .filter(|k| self.dyn_used.insert(k.clone()))
            .collect();
        for t in used {
            newly.extend(self.use_dyn(t));
        }
        // (a coercion or a closure made a trait object here: an edge now if such an object is
        // used, else when one is)
        // (the functions the body's constants hold, where code outside their crate names them)
        let held: Vec<Instance> = std::mem::take(&mut edges.values)
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        if !usage && !stop && !shim && !held.is_empty() {
            self.value_edges(did, &held);
        }
        let mut found = std::mem::take(&mut edges.found);
        // (a closure or `async` block the body builds and also calls or awaits: from where it
        // builds it)
        let built = std::mem::take(&mut edges.built);
        for (callee, span, edge) in &mut found {
            if let Some(b) = built.get(callee) {
                *span = *b;
                *edge = Edge::Built;
            }
        }
        for (key, methods, span, edge) in std::mem::take(&mut edges.deferred) {
            if self.dyn_used.contains(&key) {
                found.extend(methods.into_iter().map(|m| (m, span, edge.clone())));
            } else {
                let p = self.pending.entry(key).or_default();
                p.extend(methods.into_iter().map(|m| (m, inst, span, edge.clone())));
            }
        }
        for k in newly {
            for (callee, from, span, edge) in self.pending.remove(&k).unwrap_or_default() {
                let step = step_of(tcx, &callee, from, span, edge);
                self.enqueue(callee, Some(step));
            }
        }
        for (callee, span, edge) in found {
            if debug.is_some() {
                eprintln!("rcbom-walk:   -> {} ({:?})", callee.name(), callee.kind);
            }
            // inside an algorithm implementation, only what it calls back into is walked; the
            // rest for usage only
            if (usage || stop) && !(stop && self.calls_back(&callee)) {
                self.came(callee, || How::Usage(inst, span, edge));
                self.enqueue_usage(callee);
                continue;
            }
            let step = step_of(self.cx.tcx, &callee, inst, span, edge);
            self.enqueue(callee, Some(step));
        }
    }

    /// The trait objects a value of type `t` holds may be called: those not used before.
    fn use_dyn(&mut self, t: rustc_middle::ty::Ty<'tcx>) -> Vec<String> {
        let keys = self.dyn_keys(t, 0);
        keys.into_iter()
            .filter(|k| self.dyn_used.insert(k.clone()))
            .collect()
    }

    /// The trait objects (`dyn_key`) a value of type `t` may hold: in its type, and in the
    /// fields of the structs and enums of other crates than the standard library's in it
    /// (`Hold { cb: Box<dyn Fn()> }`).
    fn dyn_keys(&mut self, t: rustc_middle::ty::Ty<'tcx>, depth: usize) -> Vec<String> {
        // (only a whole answer is kept: one a level down does not look at its fields' fields)
        if depth == 0
            && let Some(k) = self.dyn_cache.get(&t)
        {
            return k.clone();
        }
        let tcx = self.cx.tcx;
        let mut out: Vec<String> = Vec::new();
        for g in t.walk() {
            let Some(t) = g.as_type() else { continue };
            match t.kind() {
                rustc_middle::ty::Dynamic(preds, ..) => {
                    if let Some(k) = dyn_key(tcx, preds)
                        && !out.contains(&k)
                    {
                        out.push(k);
                    }
                }
                rustc_middle::ty::Adt(adt, args)
                    if depth < 3 && !self.cx.std_crate(adt.did().krate) =>
                {
                    for f in adt.all_fields() {
                        for k in self.dyn_keys(f.ty(tcx, args).skip_norm_wip(), depth + 1) {
                            if !out.contains(&k) {
                                out.push(k);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if depth == 0 {
            self.dyn_cache.insert(t, out.clone());
        }
        out
    }

    /// A type is coerced to a trait object at `at` (in a function's body, a constant's or a
    /// static's item; `in_static`: the static's value).
    pub(super) fn coerced(
        &mut self,
        (trait_path, ty, methods, tree): Coerced,
        at: Option<crate::Place>,
        in_static: bool,
    ) {
        if let Some(t) = tree {
            self.coercion_types.entry(ty.clone()).or_insert(t);
        }
        self.coercions
            .entry((trait_path, ty))
            .or_insert((at, in_static, methods));
    }

    /// Functions held as values: `held` are those the memory of a reached static points at,
    /// or that of the constants a walked body uses (`holder`: the static, the body's
    /// function). Each of the crypto set that code outside its own crate names, in the
    /// holder's code or in what that code computes its constants from (`named_values`), is an
    /// edge the boundary check accounts for at each such naming (`BoundaryEdge::value`).
    ///
    /// The memory is what the program holds; where a function is named is read from the code
    /// apart from it, as the sites are. A naming the sites miss is then an edge no occurrence
    /// cites, which the check cites itself. One named only in its own crate came with a value
    /// of that crate (the functions inside aws-lc-rs's `aead::CHACHA20_POLY1305`): the
    /// crate's own, as a call between its functions is.
    pub(super) fn value_edges(&mut self, holder: rustc_span::def_id::DefId, held: &[Instance]) {
        let tcx = self.cx.tcx;
        let held: Vec<rustc_middle::ty::Instance<'tcx>> = held
            .iter()
            .filter(|i| matches!(i.kind, InstanceKind::Item))
            .map(|i| rustc_internal::internal(tcx, *i))
            .filter(|i| self.cx.kb_crate(i.def_id().krate))
            .collect();
        if held.is_empty() {
            return;
        }
        let mut named = Vec::new();
        named_values(tcx, holder, false, 0, &mut HashSet::new(), &mut named);
        named.sort_by_key(|(item, _, span)| (*span, tcx.def_path_hash(*item)));
        named.dedup();
        for (item, inst, span) in named {
            if item.krate == inst.def_id().krate || !held.contains(&inst) {
                continue;
            }
            if let Some(e) = self.value_edge(item, inst, span, None) {
                self.value_edges.push(e);
            }
        }
    }

    /// The edge of a function held as a value (`inst`), at `span` in the code of `item`:
    /// where that code names the function, or, with `holder`, the item of another crate whose
    /// value holds it (the item named, and the one whose own memory the function is in).
    fn value_edge(
        &self,
        item: rustc_span::def_id::DefId,
        inst: rustc_middle::ty::Instance<'tcx>,
        span: rustc_span::Span,
        holder: Option<(rustc_span::def_id::DefId, rustc_span::def_id::DefId)>,
    ) -> Option<rcbom_facts::BoundaryEdge> {
        let tcx = self.cx.tcx;
        let did = inst.def_id();
        // (as a site of the naming is placed: `Scanner::site_span`)
        let span = match derive_site(tcx, item) {
            Some(d) if !span.from_expansion() => d,
            _ => crate::names::named_span(tcx, span, did),
        };
        let (loc, expansion) = locate(tcx, span);
        if loc.line == 0 {
            return None;
        }
        let trait_path = tcx
            .trait_of_assoc(did)
            .or_else(|| tcx.trait_impl_of_assoc(did).map(|i| tcx.impl_trait_id(i)))
            .map(|t| path_of(tcx, t));
        let kind = match tcx.def_kind(item) {
            k if k.is_fn_like() => OwnerKind::Fn,
            _ => OwnerKind::Static,
        };
        Some(rcbom_facts::BoundaryEdge {
            owner: Owner {
                kind,
                name: path_of(tcx, item),
                id: def_hash(tcx, item),
                krate: crate_ref(tcx, item),
                path: path_of(tcx, item),
            },
            span: loc,
            callee: def_ref_internal(tcx, did),
            trait_path,
            coroutine: false,
            types: adt_paths(tcx, inst.args),
            through_value: false,
            value: true,
            holder: holder.map(|(named, _)| def_ref_internal(tcx, named)),
            held_in: holder.map(|(_, in_item)| {
                let mut ids = vec![def_hash(tcx, did)];
                ids.extend(tcx.trait_item_of(did).map(|t| def_hash(tcx, t)));
                (def_hash(tcx, in_item), ids)
            }),
            on_behalf: None,
            call: None,
            text: span_text(tcx, span),
            line_text: line_text(tcx, span),
            expansion,
            std_entry: None,
            self_ty: self_tree(tcx, did, inst.args),
            owner_at: crate::names::item_at(tcx, item, None),
            input_of: Vec::new(),
        })
    }

    /// The statics and constants of other crates that the code of `item` names (`named`, with
    /// where), and the local constants it names name: each function of the crypto set such an
    /// item's value holds where this code can read it (`held::readable`) is an edge at the
    /// naming, as a function named there would be. The item's own crate records where it
    /// names the function (a site in its facts); here only the memory says it is there.
    ///
    /// A static of this crate is read where it is reached (`reach_static`), a function's
    /// local constants where its code is (`named_values`).
    pub(super) fn holder_edges(
        &mut self,
        item: rustc_span::def_id::DefId,
        named: &[(statics::Named, rustc_span::Span)],
        depth: usize,
    ) {
        for &(n, span) in named {
            let (holder, constant) = match n {
                statics::Named::Static(d) => (d, false),
                statics::Named::Const(d) => (d, true),
            };
            if holder.is_local() {
                // (a constant of this crate: what its own code names, there)
                if constant && depth < 4 && self.holders_seen.insert((holder, holder, span)) {
                    let inner = statics::item_named(self.cx, holder);
                    self.holder_edges(holder, &inner, depth + 1);
                }
                continue;
            }
            if self.cx.std_crate(holder.krate) || !self.holders_seen.insert((item, holder, span)) {
                continue;
            }
            let held = match self.held.get(&holder) {
                Some(h) => h.clone(),
                None => {
                    let cx = &*self.cx;
                    let h = catch_unwind(AssertUnwindSafe(|| crate::held::readable(cx, holder)));
                    let h = std::rc::Rc::new(match h {
                        Ok(h) => h
                            .into_iter()
                            .filter(|(i, _)| self.cx.kb_crate(i.def_id().krate))
                            .collect(),
                        Err(_) => {
                            self.cx.errors += 1;
                            Vec::new()
                        }
                    });
                    self.held.insert(holder, h.clone());
                    h
                }
            };
            for &(inst, in_item) in held.iter() {
                if item.krate == inst.def_id().krate {
                    continue;
                }
                if let Some(e) = self.value_edge(item, inst, span, Some((holder, in_item))) {
                    self.value_edges.push(e);
                }
            }
        }
    }

    /// A static is reached: remember it, and walk the function pointers and vtables in its
    /// value (rustls keeps its providers as `&dyn` objects inside statics). `how`: from where
    /// (none: the walk starts at it).
    pub(super) fn reach_static(&mut self, did: rustc_span::def_id::DefId, how: Option<How>) {
        let tcx = self.cx.tcx;
        if let Some(how) = how {
            self.came_static(did, how);
        }
        let r = def_ref_internal(tcx, did);
        if !self.static_seen.insert(r.id.clone()) {
            return;
        }
        self.statics.insert(r.id.clone());
        self.static_defs.insert(did);
        if self.cx.static_interesting(did) {
            self.static_refs.push(r);
        }
        if tcx.is_foreign_item(did) {
            return;
        }
        let s = match rustc_public::mir::mono::StaticDef::try_from(rustc_public::CrateItem(
            rustc_internal::stable(did),
        )) {
            Ok(s) => s,
            Err(_) => return,
        };
        let Some(a) = catch_unwind(AssertUnwindSafe(|| s.eval_initializer().ok()))
            .ok()
            .flatten()
        else {
            return;
        };
        let mut found = Vec::new();
        let mut nested = Vec::new();
        let mut coerced = Vec::new();
        alloc_callees(tcx, &a, &mut found, &mut nested, &mut coerced, 0);
        let at = crate::names::place(tcx, tcx.def_span(did));
        for c in coerced {
            self.coerced(c, (at.0.line > 0).then(|| at.clone()), true);
        }
        let mut held = Vec::new();
        alloc_fns(&a, &mut held, 0);
        self.value_edges(did, &held);
        if did.is_local() {
            let named = statics::item_named(self.cx, did);
            self.holder_edges(did, &named, 0);
        }
        for i in found {
            self.came(i, || How::Value(did));
            self.enqueue(i, None);
        }
        for n in nested {
            self.reach_static(
                rustc_internal::internal(tcx, n.def_id()),
                Some(How::Value(did)),
            );
        }
    }
}
impl MirVisitor for AllocStatics {
    fn visit_const_operand(&mut self, c: &ConstOperand, loc: Location) {
        if let ConstantKind::Allocated(a) = c.const_.kind() {
            let mut statics = Vec::new();
            alloc_statics(a, &mut statics, &mut HashSet::new(), 0);
            self.0.extend(statics.into_iter().map(|s| (s, c.span)));
        }
        self.super_const_operand(c, loc);
    }
    fn visit_rvalue(&mut self, r: &Rvalue, loc: Location) {
        if let Rvalue::ThreadLocalRef(item) = r
            && let Ok(s) = rustc_public::mir::mono::StaticDef::try_from(*item)
        {
            self.0.push((s, loc.span()));
        }
        self.super_rvalue(r, loc);
    }
}
/// Is `local` used anywhere in `body` but where it is assigned whole, its storage marked or it
/// is dropped (a closure built and never called, passed on, stored or returned is not)?
pub(super) fn local_used(body: &Body, local: rustc_public::mir::Local) -> bool {
    if local == rustc_public::mir::RETURN_LOCAL {
        return true;
    }
    let mut u = Uses { local, used: false };
    u.visit_body(body);
    u.used
}

/// Whether `local` is used (as `local_used` counts uses) in what is visited.
struct Uses {
    local: rustc_public::mir::Local,
    used: bool,
}
impl MirVisitor for Uses {
    fn visit_statement(&mut self, stmt: &rustc_public::mir::Statement, loc: Location) {
        match &stmt.kind {
            StatementKind::StorageLive(_)
            | StatementKind::StorageDead(_)
            | StatementKind::FakeRead(..)
            | StatementKind::PlaceMention(_)
            | StatementKind::AscribeUserType { .. } => {}
            StatementKind::Assign(p, rv) if p.local == self.local && p.projection.is_empty() => {
                self.visit_rvalue(rv, loc)
            }
            _ => self.super_statement(stmt, loc),
        }
    }
    fn visit_terminator(&mut self, term: &Terminator, loc: Location) {
        match &term.kind {
            TerminatorKind::Drop { place, .. } if place.local == self.local => {}
            // (the result of a call put in it whole: assigned)
            TerminatorKind::Call {
                func,
                args,
                destination,
                ..
            } if destination.local == self.local && destination.projection.is_empty() => {
                self.visit_operand(func, loc);
                for a in args {
                    self.visit_operand(a, loc);
                }
            }
            _ => self.super_terminator(term, loc),
        }
    }
    fn visit_local(
        &mut self,
        local: &rustc_public::mir::Local,
        _: rustc_public::mir::visit::PlaceContext,
        _: Location,
    ) {
        self.used |= *local == self.local;
    }
    // (a debugger's name for it, `_never`, is no use)
    fn visit_var_debug_info(&mut self, _: &rustc_public::mir::VarDebugInfo) {}
}
impl MirVisitor for Edges<'_, '_> {
    fn visit_statement(&mut self, stmt: &rustc_public::mir::Statement, loc: Location) {
        self.cur = Some(stmt.source_info.span);
        self.dest = match &stmt.kind {
            StatementKind::Assign(p, _) if p.projection.is_empty() => Some(p.local),
            _ => None,
        };
        self.super_statement(stmt, loc);
    }

    // a type `rustc_public` cannot convert (an `async` closure's) loses one edge, not the
    // instance's others; any other panic is a bug, counted
    fn visit_terminator(&mut self, term: &Terminator, loc: Location) {
        let r = catch_unwind(AssertUnwindSafe(|| self.edges_of_terminator(term, loc)));
        self.errors += usize::from(r.is_err_and(|e| !self.unconvertible && !async_closure(&e)));
    }

    fn visit_rvalue(&mut self, rv: &Rvalue, loc: Location) {
        let r = catch_unwind(AssertUnwindSafe(|| self.edges_of_rvalue(rv, loc)));
        self.errors += usize::from(r.is_err_and(|e| !self.unconvertible && !async_closure(&e)));
    }

    fn visit_const_operand(&mut self, c: &ConstOperand, loc: Location) {
        let r = catch_unwind(AssertUnwindSafe(|| self.edges_of_const(c, loc)));
        self.errors += usize::from(r.is_err_and(|e| !self.unconvertible && !async_closure(&e)));
    }
}
impl Edges<'_, '_> {
    pub(super) fn edges_of_terminator(&mut self, term: &Terminator, loc: Location) {
        self.cur = Some(term.source_info.span);
        match &term.kind {
            TerminatorKind::Call { func, args, .. } => {
                let tys = args
                    .iter()
                    .filter_map(|a| a.ty(self.body.locals()).ok())
                    .collect();
                let mut callee = None;
                if let Ok(ty) = func.ty(self.body.locals())
                    && let Some(RigidTy::FnDef(def, args)) = ty.kind_of().rigid()
                    && let Ok(i) = Instance::resolve(*def, args)
                {
                    // (a name a macro was handed, in the expansion its call is in:
                    // `names::written`)
                    let span = match func {
                        Operand::Constant(c) => {
                            let at = rustc_internal::internal(self.tcx, c.span);
                            let call = rustc_internal::internal(self.tcx, term.source_info.span);
                            match crate::names::written(at, call) {
                                to if to == at => c.span,
                                to => rustc_internal::stable(to),
                            }
                        }
                        _ => term.source_info.span,
                    };
                    let named = path_of(self.tcx, rustc_internal::internal(self.tcx, def.def_id()));
                    self.found.push((i, span, Edge::Call { named }));
                    callee = Some(i);
                    let d = rustc_internal::internal(self.tcx, i.def.def_id());
                    let into = self.tcx.crate_name(d.krate);
                    if matches!(i.kind, InstanceKind::Shim)
                        || matches!(into.as_str(), "core" | "std" | "alloc")
                        || self.sysroot.contains(&d.krate)
                        || (origins::wrapper_crate(into.as_str()) && into.as_str() != self.own)
                    {
                        self.std_calls.push((
                            i,
                            span,
                            crate::scan::call_id(self.tcx, self.body, term),
                        ));
                    }
                }
                self.calls.push((callee, tys));
            }
            TerminatorKind::Drop { place, .. } => {
                if let Ok(ty) = place.ty(self.body.locals()) {
                    let i = Instance::resolve_drop_in_place(ty);
                    if !i.is_empty_shim() {
                        self.found.push((i, term.source_info.span, Edge::Drop));
                    }
                }
            }
            _ => {}
        }
        self.super_terminator(term, loc);
    }

    pub(super) fn edges_of_rvalue(&mut self, rv: &Rvalue, loc: Location) {
        // a closure or coroutine built here: its body runs when it is called or polled, by
        // the code it is handed to or returned to (a library's `pub async fn`, a returned
        // `impl Fn`); built here, it is reachable from here
        if let Rvalue::Aggregate(kind, _) = rv {
            let built = match kind {
                rustc_public::mir::AggregateKind::Closure(def, args) => Some((def.def_id(), args)),
                rustc_public::mir::AggregateKind::Coroutine(def, args) => {
                    Some((def.def_id(), args))
                }
                rustc_public::mir::AggregateKind::CoroutineClosure(def, args) => {
                    Some((def.def_id(), args))
                }
                _ => None,
            };
            // (a closure built and never used, `let _never = || ..;`: not run from here)
            let closure = matches!(kind, rustc_public::mir::AggregateKind::Closure(..));
            let unused = closure && self.dest.is_some_and(|d| !local_used(self.body, d));
            // (in the program's code, one only made a closure trait object, `Box::new(|..| ..)
            // as Box<dyn Fn(..)>`: run when such an object is called)
            let object = self
                .dest
                .filter(|_| closure && self.program)
                .and_then(|d| only_coerced(self.tcx, self.body, d));
            if let Some((def, args)) = built
                && !unused
            {
                let did = rustc_internal::internal(self.tcx, def);
                let iargs = rustc_internal::internal(self.tcx, args);
                if !iargs.has_non_region_param() {
                    let i = rustc_middle::ty::Instance::new_raw(did, iargs);
                    let span = self.cur.unwrap_or(self.body.span);
                    if let Some(key) = object {
                        self.deferred.push((
                            key,
                            vec![rustc_internal::stable(i)],
                            span,
                            Edge::Built,
                        ));
                    } else {
                        let i = rustc_internal::stable(i);
                        self.built.entry(i).or_insert(span);
                        self.found.push((i, span, Edge::Built));
                    }
                }
            }
        }
        if let Rvalue::Cast(kind, op, target) = rv {
            let span = self.cur.unwrap_or(self.body.span);
            if let Ok(src) = op.ty(self.body.locals()) {
                match kind {
                    CastKind::PointerCoercion(PointerCoercion::ReifyFnPointer(_)) => {
                        if let Some(RigidTy::FnDef(def, args)) = src.kind_of().rigid()
                            && let Ok(i) = Instance::resolve_for_fn_ptr(*def, args)
                        {
                            self.found.push((i, span, Edge::Pointer));
                        }
                    }
                    CastKind::PointerCoercion(PointerCoercion::ClosureFnPointer(_)) => {
                        if let Some(RigidTy::Closure(def, args)) = src.kind_of().rigid()
                            && let Ok(i) =
                                Instance::resolve_closure(*def, args, ClosureKind::FnOnce)
                        {
                            self.found.push((i, span, Edge::ClosurePointer));
                        }
                    }
                    CastKind::PointerCoercion(PointerCoercion::Unsize) => {
                        if let Some((concrete, dynamic)) = unsize_tails(&src, target) {
                            let c = rustc_internal::internal(self.tcx, concrete);
                            let d = rustc_internal::internal(self.tcx, dynamic);
                            if let rustc_middle::ty::Dynamic(preds, ..) = d.kind()
                                && let Some(c) = coercion(self.tcx, c, preds)
                            {
                                self.coerced.push((c, span, false));
                            }
                            // in the program's code, the methods a type coerced to a trait
                            // object runs are reached once such an object is used; an upcast
                            // (`&dyn Sub` to `&dyn Super`) uses what was made a `dyn Sub`
                            match (c.kind(), d.kind()) {
                                (rustc_middle::ty::Dynamic(sub, ..), _) if self.program => {
                                    self.used.extend(dyn_key(self.tcx, sub));
                                    self.found.extend(
                                        vtable_methods(self.tcx, concrete, dynamic)
                                            .into_iter()
                                            .map(|i| (i, span, Edge::Object)),
                                    );
                                }
                                (_, rustc_middle::ty::Dynamic(preds, ..))
                                    if self.program
                                        && let Some(key) = dyn_key(self.tcx, preds) =>
                                {
                                    let methods = vtable_methods_internal(self.tcx, c, preds);
                                    self.deferred.push((key, methods, span, Edge::Object));
                                    // (its drop glue runs when the object is dropped)
                                    self.found.push((
                                        Instance::resolve_drop_in_place(concrete),
                                        span,
                                        Edge::Object,
                                    ));
                                }
                                _ => {
                                    for i in vtable_methods(self.tcx, concrete, dynamic) {
                                        self.found.push((i, span, Edge::Object));
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        self.super_rvalue(rv, loc);
    }

    pub(super) fn edges_of_const(&mut self, c: &ConstOperand, loc: Location) {
        if let ConstantKind::Allocated(a) = c.const_.kind() {
            let mut found = Vec::new();
            let mut coerced = Vec::new();
            alloc_callees(self.tcx, a, &mut found, &mut Vec::new(), &mut coerced, 0);
            let mut held = Vec::new();
            alloc_fns(a, &mut held, 0);
            self.values.extend(held.into_iter().map(|i| (i, c.span)));
            self.found
                .extend(found.into_iter().map(|i| (i, c.span, Edge::Constant)));
            self.coerced
                .extend(coerced.into_iter().map(|x| (x, c.span, true)));
        }
        self.super_const_operand(c, loc);
    }
}
/// The functions a constant's memory points at, through the memory it points at: no static's
/// (each is reached itself) and no vtable's (a trait object's methods are its coercion's).
pub(super) fn alloc_fns(a: &Allocation, out: &mut Vec<Instance>, depth: usize) {
    if depth > 8 {
        return;
    }
    for (_, prov) in &a.provenance.ptrs {
        match GlobalAlloc::from(prov.0) {
            GlobalAlloc::Function(i) => out.push(i),
            GlobalAlloc::Memory(m) => alloc_fns(&m, out, depth + 1),
            _ => {}
        }
    }
}

/// Where code names functions as values, for the value a static or a constant holds: every
/// constant of a function's type in the code of item `did` and in its own constants, with
/// the item and the function it resolves to; and the same of what that code is computed
/// from at compile time: the constant items it names, and, in a static's or a constant's
/// code (`ctfe`), the `const fn`s it calls. Of this crate only: another crate's metadata keeps
/// the code of some of its constants and not of others, and does not say which.
pub(super) fn named_values<'tcx>(
    tcx: TyCtxt<'tcx>,
    did: rustc_span::def_id::DefId,
    ctfe: bool,
    depth: usize,
    seen: &mut HashSet<rustc_span::def_id::DefId>,
    out: &mut Vec<(
        rustc_span::def_id::DefId,
        rustc_middle::ty::Instance<'tcx>,
        rustc_span::Span,
    )>,
) {
    use rustc_hir::def::DefKind;
    use rustc_middle::mir::visit::Visitor;
    use rustc_middle::ty::TypeVisitableExt;
    struct Named<'a, 'tcx> {
        tcx: TyCtxt<'tcx>,
        item: rustc_span::def_id::DefId,
        out: &'a mut Vec<(
            rustc_span::def_id::DefId,
            rustc_middle::ty::Instance<'tcx>,
            rustc_span::Span,
        )>,
        /// The items the code is computed from: (item, whether its code is run at compile
        /// time).
        next: Vec<(rustc_span::def_id::DefId, bool)>,
        ctfe: bool,
        /// The body being read: the statement a constant is in is the code around it
        /// (`names::written`).
        body: &'a rustc_middle::mir::Body<'tcx>,
    }
    impl<'tcx> Visitor<'tcx> for Named<'_, 'tcx> {
        fn visit_const_operand(
            &mut self,
            c: &rustc_middle::mir::ConstOperand<'tcx>,
            at: rustc_middle::mir::Location,
        ) {
            let tcx = self.tcx;
            let span = crate::names::written(c.span, self.body.source_info(at).span);
            if let rustc_middle::ty::FnDef(d, args) = *c.const_.ty().kind()
                && !args.skip_binder().has_non_region_param()
                && let Ok(Some(i)) = rustc_middle::ty::Instance::try_resolve(
                    tcx,
                    rustc_middle::ty::TypingEnv::fully_monomorphized(),
                    d,
                    args.skip_binder(),
                )
            {
                self.out.push((self.item, i, span));
                if self.ctfe && i.def_id().is_local() && tcx.is_const_fn(i.def_id()) {
                    self.next.push((i.def_id(), true));
                }
            }
            if let rustc_middle::mir::Const::Unevaluated(uv, _) = c.const_
                && uv.promoted.is_none()
                && !uv.args.has_non_region_param()
                && let Some(def) = crate::statics::resolve_const(tcx, uv.def, uv.args, None)
                && def.is_local()
            {
                self.next.push((def, true));
            }
        }
    }
    if depth > 6 || seen.len() > 256 || !seen.insert(did) {
        return;
    }
    let kind = tcx.def_kind(did);
    let constant = matches!(
        kind,
        DefKind::Static { .. } | DefKind::Const | DefKind::AssocConst | DefKind::AnonConst
    );
    let ctfe = ctfe || constant;
    let function = kind.is_fn_like() && !tcx.is_constructor(did);
    let body = if constant || (ctfe && function && tcx.is_const_fn(did)) {
        did.is_local().then(|| tcx.mir_for_ctfe(did))
    } else if function {
        tcx.is_mir_available(did).then(|| tcx.optimized_mir(did))
    } else {
        None
    };
    let Some(body) = body else {
        return;
    };
    let mut v = Named {
        tcx,
        item: did,
        out,
        next: Vec::new(),
        ctfe,
        body,
    };
    v.visit_body(body);
    for p in tcx.promoted_mir(did).iter() {
        v.body = p;
        v.visit_body(p);
    }
    let next = std::mem::take(&mut v.next);
    for (d, c) in next {
        named_values(tcx, d, c, depth + 1, seen, out);
    }
}

/// Function pointers and vtables inside a constant's memory; statics are reported separately.
pub(super) fn alloc_callees(
    tcx: TyCtxt<'_>,
    a: &Allocation,
    found: &mut Vec<Instance>,
    statics: &mut Vec<rustc_public::mir::mono::StaticDef>,
    coerced: &mut Vec<Coerced>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    for (_, prov) in &a.provenance.ptrs {
        match GlobalAlloc::from(prov.0) {
            GlobalAlloc::Function(i) => found.push(i),
            GlobalAlloc::Memory(m) => alloc_callees(tcx, &m, found, statics, coerced, depth + 1),
            GlobalAlloc::Static(s) => statics.push(s),
            GlobalAlloc::VTable(..) => {
                let id = rustc_internal::internal(tcx, prov.0);
                if let rustc_middle::mir::interpret::GlobalAlloc::VTable(ty, preds) =
                    tcx.global_alloc(id)
                {
                    // as for an unsizing coercion: the methods and the type's drop glue
                    coerced.extend(coercion(tcx, ty, preds));
                    found.extend(vtable_methods_internal(tcx, ty, preds));
                    found.push(Instance::resolve_drop_in_place(rustc_internal::stable(ty)));
                }
            }
            GlobalAlloc::TypeId { .. } => {}
        }
    }
}
/// For an unsizing coercion `P<T> -> P<dyn Trait>`, the pair `(T, dyn Trait)`.
pub(super) fn unsize_tails(src: &Ty, dst: &Ty) -> Option<(Ty, Ty)> {
    let (s, d) = (src.kind_of(), dst.kind_of());
    let (s, d) = (s.rigid()?, d.rigid()?);
    match (s, d) {
        (_, RigidTy::Dynamic(..)) => Some((*src, *dst)),
        (
            RigidTy::Ref(_, a, _) | RigidTy::RawPtr(a, _),
            RigidTy::Ref(_, b, _) | RigidTy::RawPtr(b, _),
        ) => unsize_tails(a, b),
        (RigidTy::Adt(da, aa), RigidTy::Adt(db, ab)) if da == db => aa
            .0
            .iter()
            .zip(ab.0.iter())
            .find_map(|(x, y)| match (x, y) {
                (GenericArgKind::Type(x), GenericArgKind::Type(y)) if x != y => unsize_tails(x, y),
                _ => None,
            }),
        _ => None,
    }
}
/// A coercion of `concrete` to a trait object with predicates `preds`: the trait's path, the
/// type's (an ADT's defining path with its type arguments, `app::W<app::A>`; `dyn` and the
/// trait of another trait object; any other type as rustc prints it), and for each method of
/// the object the body it runs for the type (`origins::body_name`).
pub(super) fn coercion<'tcx>(
    tcx: TyCtxt<'tcx>,
    concrete: rustc_middle::ty::Ty<'tcx>,
    preds: &'tcx rustc_middle::ty::List<rustc_middle::ty::PolyExistentialPredicate<'tcx>>,
) -> Option<Coerced> {
    let t = path_of(tcx, preds.principal_def_id()?);
    let ty = match concrete.kind() {
        rustc_middle::ty::Adt(adt, _) => {
            type_name(tcx, concrete).unwrap_or_else(|| path_of(tcx, adt.did()))
        }
        // an upcast (`&dyn Sub` to `&dyn Super`): the types coerced to `Sub`; none for the
        // same trait (a reborrow)
        rustc_middle::ty::Dynamic(p, ..) => {
            let sub = path_of(tcx, p.principal_def_id()?);
            if sub == t {
                return None;
            }
            format!("dyn {sub}")
        }
        _ => crate::names::shown(tcx, concrete),
    };
    // each method of the vtable: the trait's item it is, and the body it runs
    let methods = if concrete.is_trait() {
        Vec::new()
    } else {
        let principal = preds.principal()?;
        let trait_ref = principal.with_self_ty(tcx, concrete);
        let trait_ref = tcx.instantiate_bound_regions_with_erased(trait_ref);
        tcx.vtable_entries(trait_ref)
            .iter()
            .filter_map(|e| match e {
                rustc_middle::ty::VtblEntry::Method(i) => Some(*i),
                _ => None,
            })
            .filter_map(|i| {
                let d = i.def_id();
                let item = if tcx.trait_of_assoc(d).is_some() {
                    d
                } else {
                    tcx.trait_item_of(d)?
                };
                Some((
                    path_of(tcx, item),
                    crate::origins::body_name(tcx, i)?,
                    crate::links::method_sig(tcx, i.def_id(), i.args),
                ))
            })
            .collect()
    };
    // (a struct or enum as the knowledge base matches types: a crypto type made a trait object
    // is what a call on the object may run)
    let tree = matches!(concrete.kind(), rustc_middle::ty::Adt(..))
        .then(|| ty_tree(tcx, &rustc_internal::stable(concrete), 0));
    Some((t, ty, methods, tree))
}
/// The named constant a body's constant operand at `span` is (`KP` in `KP.alg()`), read from
/// the item's MIR, where it is not evaluated away.
pub(super) fn const_item_at(
    tcx: TyCtxt<'_>,
    did: rustc_span::def_id::DefId,
    span: rustc_span::Span,
) -> Option<rustc_span::def_id::DefId> {
    use rustc_middle::mir::visit::Visitor;
    struct V {
        span: rustc_span::Span,
        out: Option<rustc_span::def_id::DefId>,
    }
    impl<'tcx> Visitor<'tcx> for V {
        fn visit_const_operand(
            &mut self,
            c: &rustc_middle::mir::ConstOperand<'tcx>,
            _: rustc_middle::mir::Location,
        ) {
            if c.span == self.span
                && let rustc_middle::mir::Const::Unevaluated(uv, _) = c.const_
                && uv.promoted.is_none()
            {
                self.out = Some(uv.def);
            }
        }
    }
    if !tcx.is_mir_available(did) || tcx.is_closure_like(did) && !did.is_local() {
        return None;
    }
    let mut v = V { span, out: None };
    v.visit_body(tcx.optimized_mir(did));
    v.out
}
pub(super) fn vtable_methods(tcx: TyCtxt<'_>, concrete: Ty, dynamic: Ty) -> Vec<Instance> {
    let c = rustc_internal::internal(tcx, concrete);
    let d = rustc_internal::internal(tcx, dynamic);
    let mut out = Vec::new();
    if let rustc_middle::ty::Dynamic(preds, ..) = d.kind() {
        out = vtable_methods_internal(tcx, c, preds);
    }
    out.push(Instance::resolve_drop_in_place(concrete));
    out
}
pub(super) fn vtable_methods_internal<'tcx>(
    tcx: TyCtxt<'tcx>,
    concrete: rustc_middle::ty::Ty<'tcx>,
    preds: &'tcx rustc_middle::ty::List<rustc_middle::ty::PolyExistentialPredicate<'tcx>>,
) -> Vec<Instance> {
    let Some(principal) = preds.principal() else {
        return Vec::new();
    };
    let trait_ref = principal.with_self_ty(tcx, concrete);
    let trait_ref = tcx.instantiate_bound_regions_with_erased(trait_ref);
    tcx.vtable_entries(trait_ref)
        .iter()
        .filter_map(|e| match e {
            rustc_middle::ty::VtblEntry::Method(i) => Some(rustc_internal::stable(*i)),
            _ => None,
        })
        .collect()
}

/// The key of a trait object in `Walker::dyn_used`: its trait with the trait's arguments,
/// lifetimes left out (`core::ops::function::Fn<(&[u8],)>`); none for one of no trait (`dyn
/// Send`), which has no methods.
pub(super) fn dyn_key<'tcx>(
    tcx: TyCtxt<'tcx>,
    preds: &'tcx rustc_middle::ty::List<rustc_middle::ty::PolyExistentialPredicate<'tcx>>,
) -> Option<String> {
    let p = preds.principal()?;
    let p = tcx.instantiate_bound_regions_with_erased(p);
    let args: Vec<String> = p
        .args
        .types()
        .map(|t| crate::names::shown(tcx, t))
        .collect();
    Some(format!("{}<{}>", path_of(tcx, p.def_id), args.join(", ")))
}

/// Does a call of `did` only drop its argument (`drop(x)`, a `Drop::drop`, `drop_in_place`):
/// never calls a trait object it holds?
fn drops_only(tcx: TyCtxt<'_>, did: rustc_span::def_id::DefId) -> bool {
    tcx.trait_of_assoc(did)
        .is_some_and(|t| tcx.lang_items().drop_trait() == Some(t))
        || matches!(
            path_of(tcx, did).as_str(),
            "core::mem::drop" | "core::ptr::drop_in_place"
        )
}

/// The trait object (`dyn_key`) the closure in `local` is only made: borrowed or boxed (`&c`,
/// `Box::new(c)`), and that alone coerced to one (`as &dyn Fn(..)`, `as Box<dyn Fn(..)>`).
fn only_coerced(tcx: TyCtxt<'_>, body: &Body, local: rustc_public::mir::Local) -> Option<String> {
    enum Use<'b> {
        Stmt(&'b rustc_public::mir::Statement),
        Term(&'b Terminator),
    }
    // the one place `l` is used (not where it is assigned whole, its storage marked or it is
    // dropped), if one
    let one_use = |l: rustc_public::mir::Local| -> Option<Use<'_>> {
        let mut found = None;
        let mut n = 0;
        for (bb, block) in body.blocks.iter().enumerate() {
            for (i, st) in block.statements.iter().enumerate() {
                let mut u = Uses {
                    local: l,
                    used: false,
                };
                u.visit_statement(
                    st,
                    rustc_public::mir::visit::statement_location(body, &bb, i),
                );
                if u.used {
                    n += 1;
                    found = Some(Use::Stmt(st));
                }
            }
            let mut u = Uses {
                local: l,
                used: false,
            };
            u.visit_terminator(
                &block.terminator,
                rustc_public::mir::visit::terminator_location(body, &bb),
            );
            if u.used {
                n += 1;
                found = Some(Use::Term(&block.terminator));
            }
        }
        (n == 1).then_some(found).flatten()
    };
    let whole = |o: &Operand, l: rustc_public::mir::Local| matches!(o, Operand::Move(q) | Operand::Copy(q) if q.local == l && q.projection.is_empty());
    // what holds it next: a borrow of it, or the box it is moved into
    let next = match one_use(local) {
        Some(Use::Stmt(st)) => match &st.kind {
            StatementKind::Assign(p, Rvalue::Ref(_, _, q) | Rvalue::AddressOf(_, q))
                if q.local == local && q.projection.is_empty() && p.projection.is_empty() =>
            {
                p.local
            }
            _ => return None,
        },
        Some(Use::Term(t)) => match &t.kind {
            TerminatorKind::Call {
                func,
                args,
                destination,
                ..
            } if args.len() == 1
                && whole(&args[0], local)
                && destination.projection.is_empty()
                && let Ok(fty) = func.ty(body.locals())
                && let Some(RigidTy::FnDef(def, _)) = fty.kind_of().rigid()
                && path_of(tcx, rustc_internal::internal(tcx, def.def_id()))
                    == "alloc::boxed::Box::<T>::new" =>
            {
                destination.local
            }
            _ => return None,
        },
        None => return None,
    };
    // and that coerced to a trait object
    let Some(Use::Stmt(st)) = one_use(next) else {
        return None;
    };
    let StatementKind::Assign(
        _,
        Rvalue::Cast(CastKind::PointerCoercion(PointerCoercion::Unsize), o, target),
    ) = &st.kind
    else {
        return None;
    };
    if !whole(o, next) {
        return None;
    }
    let (_, d) = unsize_tails(&o.ty(body.locals()).ok()?, target)?;
    match rustc_internal::internal(tcx, d).kind() {
        rustc_middle::ty::Dynamic(preds, ..) => dyn_key(tcx, preds),
        _ => None,
    }
}
/// The start of the source text where a span is cited (for a macro's code, at the outermost
/// invocation).
pub(crate) fn cited_head(tcx: TyCtxt<'_>, span: rustc_span::Span) -> Option<String> {
    let span = crate::names::written(span, span);
    let at = if span.from_expansion() {
        span.source_callsite()
    } else {
        span
    };
    crate::names::span_head(tcx, at, 60)
}
/// The fingerprint of where a span is cited, in its line.
pub(crate) fn cited_mark(tcx: TyCtxt<'_>, span: rustc_span::Span) -> Option<String> {
    let span = crate::names::written(span, span);
    let at = if span.from_expansion() {
        span.source_callsite()
    } else {
        span
    };
    crate::names::span_mark(tcx, at)
}
