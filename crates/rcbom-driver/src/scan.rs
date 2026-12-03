//! The per-item scan: the sites a body or an initializer names (`Scanner`).

use super::*;

/// Statics an allocation points at, following plain memory but not into other statics.
pub(super) fn alloc_statics(
    a: &Allocation,
    out: &mut Vec<rustc_public::mir::mono::StaticDef>,
    seen: &mut HashSet<rustc_public::mir::alloc::AllocId>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    for (_, prov) in &a.provenance.ptrs {
        if !seen.insert(prov.0) {
            continue;
        }
        match GlobalAlloc::from(prov.0) {
            GlobalAlloc::Static(s) => out.push(s),
            GlobalAlloc::Memory(m) => alloc_statics(&m, out, seen, depth + 1),
            _ => {}
        }
    }
}
/// Is a caught panic `rustc_public`'s for an `async` closure's type, which it cannot convert
/// yet ("FIXME(async_closures)"), wherever the type sits (a capture's field, a callee's
/// generic argument)?
pub(crate) fn async_closure(e: &Box<dyn std::any::Any + Send>) -> bool {
    let msg = e
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| e.downcast_ref::<&str>().copied())
        .unwrap_or("");
    msg.contains("FIXME(async_closures)")
}
/// Does a local of `body` have a type `rustc_public` cannot convert yet? An `async` closure's
/// (`CoroutineClosure`): converting it panics ("FIXME(async_closures): Lower these to SMIR").
/// Reading a statement or call that involves one is a known limit of the interface, not a bug.
pub(crate) fn has_unconvertible(tcx: TyCtxt<'_>, body: &Body) -> bool {
    let unconvertible = |ty: rustc_public::ty::Ty| {
        rustc_internal::internal(tcx, ty).walk().any(|g| {
            g.as_type()
                .is_some_and(|t| matches!(t.kind(), rustc_middle::ty::CoroutineClosure(..)))
        })
    };
    // in a local's type, or in a callee's generic arguments (`apply::<{async closure}>`)
    body.locals().iter().any(|l| unconvertible(l.ty))
        || body.blocks.iter().any(|b| match &b.terminator.kind {
            rustc_public::mir::TerminatorKind::Call { func, .. } => {
                func.ty(body.locals()).is_ok_and(unconvertible)
            }
            _ => false,
        })
}
impl<'a, 'tcx> Scanner<'a, 'tcx> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        cx: &'a mut Cx<'tcx>,
        body: &'a Body,
        def: Option<rustc_span::def_id::DefId>,
        owner: Owner,
        tier: Tier,
        via: Vec<ViaStep>,
        out: &'a mut Vec<Site>,
        item: Option<(
            rustc_span::def_id::DefId,
            rustc_middle::ty::GenericArgsRef<'tcx>,
        )>,
    ) -> Self {
        let mut origins = origins::Origins::new(cx.tcx, body, def);
        if let Some((item, args)) = item {
            origins = origins.with_item(item, args);
        }
        let unconvertible = has_unconvertible(cx.tcx, body);
        let owner_at = def.and_then(|d| {
            crate::names::item_at(cx.tcx, d, Some(rustc_internal::internal(cx.tcx, body.span)))
        });
        Scanner {
            cx,
            body,
            owner,
            tier,
            via,
            out,
            statics: Vec::new(),
            origins,
            unconvertible,
            def,
            owner_at,
            lib_generic: false,
            boundary: Vec::new(),
            cur_call: None,
            around: None,
        }
    }

    /// A span as the macro whose code it is in wrote it, by the statement being scanned
    /// (`names::written`).
    fn written(&self, span: rustc_span::Span) -> rustc_span::Span {
        crate::names::written(span, self.around.unwrap_or(span))
    }

    /// Where a site at `internal` is: code a derive generates with an input token's span
    /// (`quote_spanned!` at a field's name) is the derive's, not the field's.
    fn site_span(&self, internal: rustc_span::Span) -> rustc_span::Span {
        let internal = self.written(internal);
        if !internal.from_expansion()
            && let Some(did) = self.def
            && let Some(call) = derive_site(self.cx.tcx, did)
        {
            return call;
        }
        internal
    }

    /// A call of a walked body into a crate of the crypto set other than its own, by the
    /// function it resolves to, at the position a site of it has (`Reach::boundary`). In a
    /// library's generic function (`lib_generic`), which no instance shows, resolved for its own
    /// type parameters where they fix the function (`scalar * point` on curve25519-dalek's
    /// types), else the function named (`<D as Digest>::update`: digest's).
    fn boundary_edge(&mut self, func: &Operand, term: &Terminator) {
        let tcx = self.cx.tcx;
        let Ok(ty) = func.ty(self.body.locals()) else {
            return;
        };
        let kind = ty.kind_of();
        let Some(RigidTy::FnDef(def, args)) = kind.rigid() else {
            return;
        };
        let named = rustc_internal::internal(tcx, def.def_id());
        let iargs = rustc_internal::internal(tcx, args);
        // (arguments with the function's own parameters are resolved in its environment, not
        // as a monomorphic instance, which rustc_public's resolution assumes)
        let (did, iargs) = if iargs.has_non_region_param() || iargs.has_aliases() {
            if !self.lib_generic {
                return;
            }
            let Some(item) = self.def else {
                return;
            };
            let env = rustc_middle::ty::TypingEnv::post_analysis(tcx, item);
            match rustc_middle::ty::Instance::try_resolve(
                tcx,
                env,
                named,
                tcx.erase_and_anonymize_regions(iargs),
            ) {
                Ok(Some(i)) => (i.def_id(), i.args),
                _ => (named, iargs),
            }
        } else {
            match Instance::resolve(*def, args) {
                Ok(inst) => (
                    rustc_internal::internal(tcx, inst.def.def_id()),
                    rustc_internal::internal(tcx, inst).args,
                ),
                Err(_) => return,
            }
        };
        if !self.cx.kb_crate(did.krate) || self.def.is_some_and(|d| d.krate == did.krate) {
            return;
        }
        // the callee's name; for a function held in a place, the call's callee expression; for
        // an operator (`point * scalar`), the operator
        let call_span = rustc_internal::internal(tcx, term.source_info.span);
        let span = match func {
            Operand::Constant(_)
                if !call_span.from_expansion() && operator(tcx, named).is_some() =>
            {
                operator(tcx, named).and_then(|op| operator_span(tcx, call_span, op))
            }
            Operand::Constant(c) => Some(crate::names::named_span(
                tcx,
                self.written(rustc_internal::internal(tcx, c.span)),
                named,
            )),
            _ => callee_span(tcx, call_span).or_else(|| {
                self.origins
                    .callee_name_span(func, term)
                    .map(|s| rustc_internal::internal(tcx, s))
            }),
        };
        let Some(span) = span else {
            return;
        };
        let span = self.site_span(span);
        let (loc, expansion) = locate(tcx, span);
        if loc.line == 0 {
            return;
        }
        // (a trait's method, or one an impl of a trait writes)
        let trait_path = tcx
            .trait_of_assoc(did)
            .or_else(|| tcx.trait_impl_of_assoc(did).map(|i| tcx.impl_trait_id(i)))
            .map(|t| path_of(tcx, t));
        self.boundary.push(rcbom_facts::BoundaryEdge {
            owner: self.owner.clone(),
            span: loc,
            callee: def_ref_internal(tcx, did),
            trait_path,
            coroutine: tcx.is_coroutine(did),
            types: adt_paths(tcx, iargs),
            through_value: !matches!(func, Operand::Constant(_)),
            value: false,
            holder: None,
            held_in: None,
            on_behalf: None,
            call: self.cur_call.clone(),
            text: span_text(tcx, span),
            line_text: line_text(tcx, span),
            expansion,
            std_entry: None,
            self_ty: self_tree(tcx, did, iargs),
            owner_at: self.owner_at.clone(),
            input_of: Vec::new(),
        });
    }

    pub(super) fn push_internal(&mut self, internal: rustc_span::Span, target: Target) {
        let internal = self.site_span(internal);
        let text = span_text(self.cx.tcx, internal);
        let line_text = line_text(self.cx.tcx, internal);
        let (span, expansion) = locate(self.cx.tcx, internal);
        if span.line == 0 {
            // compiler-generated code (shims), and operands an optimization rebuilt, have no
            // source position
            if std::env::var_os("RCBOM_DEBUG").is_some() {
                eprintln!(
                    "rcbom-driver: site without a position dropped in {}: {:?}",
                    self.owner.name, target
                );
            }
            return;
        }
        self.out.push(Site {
            tier: self.tier,
            owner: self.owner.clone(),
            span,
            text,
            line_text,
            expansion,
            target,
            via: self.via.clone(),
            call: self.cur_call.clone(),
            owner_at: self.owner_at.clone(),
            input_of: Vec::new(),
        });
    }

    /// A call through a pointer or a trait object of a function: at its callee, with where the
    /// pointer comes from; an unknown pointer when that is not known or the call has no callee
    /// to place it at (the analysis takes it as a call of any function made a pointer).
    pub(super) fn push_pointer(
        &mut self,
        origin: Origin,
        const_args: Vec<Option<i128>>,
        arg_origins: Vec<Origin>,
        arg_lens: Vec<Option<u64>>,
        sig: Option<String>,
        term: &Terminator,
    ) {
        let tcx = self.cx.tcx;
        let at = rustc_internal::internal(tcx, term.source_info.span);
        let (call, origin) = match callee_span(tcx, at) {
            Some(call) if !matches!(origin, Origin::Truncated) => (call, origin),
            Some(call) => (call, Origin::Unknown),
            None => (at, Origin::Unknown),
        };
        self.push_internal(
            call,
            Target::Pointer {
                origin,
                const_args,
                arg_origins,
                arg_lens,
                sig,
            },
        );
    }

    /// Is a call (or a function used as a value) of `def::<args>` a crypto fact?
    pub(super) fn interesting(&self, def: &rustc_public::ty::FnDef, args: &GenericArgs) -> bool {
        let tcx = self.cx.tcx;
        let did = rustc_internal::internal(tcx, def.def_id());
        let iargs = rustc_internal::internal(tcx, args);
        // not monomorphic (`<A as KeyInit>::new_from_slice`, `Hkdf::<<Kdf as Kdf>::Hash>`):
        // the walk sees the instances; in a library's generic function its users can call,
        // which only they instantiate, a call into a KB crate is kept with its types as
        // parameters (`Sha256::digest::<impl AsRef<[u8]>>`, `v.shuffle::<R>(rng)`), and so
        // is the standard library's constructor or conversion of a crypto type whose
        // arguments are the caller's (`SigningKey::<P>::try_from(bytes)`), as it is in an
        // instance
        let krate = crate::names::crate_name(tcx, did.krate);
        if iargs.has_non_region_param() || iargs.has_aliases() {
            return self.lib_generic
                && (self.cx.kb_crate(did.krate)
                    || (self.cx.is_std(&krate)
                        && self.std_makes(did, &arg_trees(tcx, &args.0, 0))));
        }
        if self.cx.kb_crate(did.krate) {
            return true;
        }
        let trees = arg_trees(tcx, &args.0, 0);
        if !trees.iter().any(|t| tree_mentions(t, self.cx)) {
            return false;
        }
        if self.cx.is_std(&krate) {
            return self.std_makes(did, &trees);
        }
        // another crate's generic function with a crypto type as argument: a crypto fact only
        // if that parameter is bounded by a trait of a KB crate (`fn seal<A: Aead>`), not a
        // container (`Mutex::new(cipher)`)
        kb_bounded(tcx, did, iargs, &|c| self.cx.kb_crate(c))
    }

    /// Is a function of the standard library, called with the types `trees`, one that makes or
    /// feeds a value of a crypto type?
    fn std_makes(&self, did: rustc_span::def_id::DefId, trees: &[TyTree]) -> bool {
        let tcx = self.cx.tcx;
        // `Result::unwrap`, `Vec::push`, `Clone::clone`, drop glue: the standard library
        // handling a crypto value is not a use of it. Constructors and conversions the
        // crypto type implements are: `<Argon2 as Default>::default()`,
        // `StaticSecret::from([7u8; 32])`, `SigningKey::try_from(bytes)`, `bytes.into()`;
        // so is data written into it through its `io::Write` impl (`h.write_all(data)`,
        // `io::copy(&mut file, &mut h)` hashing a file), or through its `Hasher` impl, and
        // what `finish` reads from it (siphasher's types are fed and read that way)
        let Some(tr) = tcx.trait_of_assoc(did) else {
            return path_of(tcx, did).ends_with("io::copy::copy")
                && matches!(trees.get(1), Some(TyTree::Adt { krate, .. }) if self.cx.kb_ref(krate));
        };
        let name = tcx.get_diagnostic_name(tr).map(|s| s.to_string());
        let constructed = match name.as_deref() {
            Some("Default" | "From" | "TryFrom" | "FromStr" | "IoWrite") => trees.first(),
            // `Into<T>`: `Self` is the source, `T` the crypto type
            Some("Into" | "TryInto") => trees.get(1),
            _ if path_of(tcx, tr) == "core::hash::Hasher" => trees.first(),
            _ => None,
        };
        matches!(
            constructed,
            Some(TyTree::Adt { krate, .. }) if self.cx.kb_ref(krate)
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_call(
        &mut self,
        def: &rustc_public::ty::FnDef,
        args: &GenericArgs,
        span: Span,
        call: Option<(&[Operand], &Terminator)>,
    ) {
        let internal = rustc_internal::internal(self.cx.tcx, span);
        self.record_call_at(def, args, internal, call, None);
    }

    /// `record_call` at a compiler span; `through`: where the function a pointer call calls was
    /// named.
    pub(super) fn record_call_at(
        &mut self,
        def: &rustc_public::ty::FnDef,
        args: &GenericArgs,
        span: rustc_span::Span,
        call: Option<(&[Operand], &Terminator)>,
        through: Option<(Loc, rustc_span::Span)>,
    ) {
        let tcx = self.cx.tcx;
        let did = rustc_internal::internal(tcx, def.def_id());
        // (a name a macro was handed, in the expansion the statement is in)
        let span = crate::names::named_span(tcx, self.written(span), did);
        // where the function is named: where the pointer called was made, or here when it is
        // named as a value
        let named = match &through {
            Some((_, at)) => Some(*at),
            None => call.is_none().then(|| self.site_span(span)),
        };
        let through = through.map(|(l, _)| l);
        let callee = def_ref_internal(tcx, did);
        let method = strip_generics(&callee.path)
            .rsplit("::")
            .next()
            .unwrap_or_default()
            .to_string();
        let (mut self_ty, mut own) = split_self(tcx, def.def_id(), args);
        // `bytes.into()` constructs its target: the crypto type is the one the call is about
        if let Some(tr) = tcx.trait_of_assoc(did)
            && matches!(
                tcx.get_diagnostic_name(tr)
                    .map(|s| s.to_string())
                    .as_deref(),
                Some("Into" | "TryInto")
            )
            && !own.is_empty()
        {
            self_ty = Some(own.remove(0));
        }
        // `io::copy(&mut reader, &mut h)` writes into its writer: the crypto type it is about
        if self_ty.is_none() && own.len() == 2 && path_of(tcx, did).ends_with("io::copy::copy") {
            self_ty = Some(own.remove(1));
        }
        // a call inside an algorithm or trait crate to a function of its own is the
        // implementation's internals: the analysis makes no occurrence from what such a crate's
        // code calls, so where the arguments come from is not recorded (in p384's generated
        // field arithmetic each of two thousand carry-chain calls has arguments that are trees
        // of hundreds of earlier calls: 190 MB of facts for one crate)
        let internals =
            did.krate == rustc_span::def_id::LOCAL_CRATE && self.cx.stop_crate(did.krate);
        let (const_args, arg_origins, arg_lens) = match call {
            Some((call_args, term)) if !internals => self.call_values(call_args, term),
            _ => (Vec::new(), Vec::new(), Vec::new()),
        };
        self.push_internal(
            span,
            Target::Call {
                callee,
                method,
                self_ty,
                args: own,
                const_args,
                arg_origins,
                arg_lens,
                through,
                value: call.is_none(),
                takes_self: tcx.opt_associated_item(did).is_some_and(|a| a.is_method()),
                named_text: named.and_then(|s| crate::walk::cited_head(tcx, s)),
                named_mark: named.and_then(|s| crate::walk::cited_mark(tcx, s)),
            },
        );
    }

    /// The value arguments of a call: integer constants, origins, array lengths.
    #[allow(clippy::type_complexity)]
    pub(super) fn call_values(
        &self,
        call_args: &[Operand],
        term: &Terminator,
    ) -> (Vec<Option<i128>>, Vec<Origin>, Vec<Option<u64>>) {
        let origins: Vec<Origin> = call_args
            .iter()
            .map(|a| self.origins.of_arg(a, term))
            .collect();
        let consts = call_args
            .iter()
            .zip(&origins)
            .map(|(a, o)| {
                const_int(a).or(match o {
                    Origin::Const { value, .. }
                    | Origin::Data { value, .. }
                    | Origin::Unit { value, .. } => *value,
                    _ => None,
                })
            })
            .collect();
        let lens = call_args
            .iter()
            .map(|a| self.origins.array_len(a, term))
            .collect();
        (consts, origins, lens)
    }

    /// A call of function `def` held in a pointer or a place, named at `named`: the operation
    /// runs at the call (cited at its callee expression); the function was named where it was
    /// made the value. At the naming when the call has no callee expression in source.
    pub(super) fn record_through(
        &mut self,
        def: &rustc_public::ty::FnDef,
        args: &GenericArgs,
        named: Span,
        call_args: &[Operand],
        term: &Terminator,
    ) {
        let tcx = self.cx.tcx;
        let named = rustc_internal::internal(tcx, named);
        let call = callee_span(tcx, rustc_internal::internal(tcx, term.source_info.span));
        let through = Some(locate(tcx, named).0).filter(|l| l.line != 0);
        match (call, through) {
            (Some(call), Some(t)) => {
                self.record_call_at(def, args, call, Some((call_args, term)), Some((t, named)))
            }
            _ => self.record_call_at(def, args, named, Some((call_args, term)), None),
        }
    }

    /// A KB function used as a value (`iter.map(Sha256::digest)`, `let h: fn(..) = digest`):
    /// recorded where it is named (`Call::value`).
    pub(super) fn function_value(&mut self, op: &Operand) {
        if let Operand::Constant(c) = op
            && let Some(RigidTy::FnDef(def, args)) = c.const_.ty().kind_of().rigid()
            && self.interesting(def, args)
        {
            self.record_call(def, args, c.span, None);
        }
    }
}
/// The callee expression of a call written in source (`h` of `h(x)`, `(h.f)` of `(h.f)(x)`,
/// `get()` of `get()(x)`, `fs[0]` of `fs[0](x)`): what precedes the argument list, the last
/// parenthesised group of the call's text; `None` when the call is not written as one (a
/// macro's, an operator's).
pub(crate) fn callee_span(tcx: TyCtxt<'_>, call: rustc_span::Span) -> Option<rustc_span::Span> {
    if call.from_expansion() {
        return None;
    }
    let text = tcx.sess.source_map().span_to_snippet(call).ok()?;
    let len = args_start(&text)?;
    let callee = text[..len].trim_end();
    if callee.is_empty() {
        return None;
    }
    Some(call.with_hi(call.lo() + rustc_span::BytePos(callee.len() as u32)))
}
/// Where the last top-level parenthesised group of `text` starts, when it ends the text:
/// brackets inside string and character literals do not count.
pub(super) fn args_start(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    let (mut depth, mut i, mut last, mut closed_at) = (0usize, 0usize, None, None);
    while i < b.len() {
        match b[i] {
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            // a character literal (`'('`, `'\''`), not a lifetime (`'a`)
            b'\'' if b.get(i + 2) == Some(&b'\'') => i += 2,
            b'\'' if b.get(i + 1) == Some(&b'\\') => {
                // past the backslash and the escaped character
                i += 3;
                while i < b.len() && b[i] != b'\'' {
                    i += 1;
                }
            }
            b'(' | b'[' | b'{' => {
                if depth == 0 && b[i] == b'(' {
                    last = Some(i);
                }
                depth += 1;
            }
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    closed_at = Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    let end = text.trim_end().len().checked_sub(1)?;
    (depth == 0 && closed_at == Some(end) && b[end] == b')').then_some(last?)
}
/// The body without the blocks no execution reaches: those behind a branch on a constant
/// (`if cfg!(debug_assertions)` is `if false` in a release build, which MIR level 0 keeps).
/// Their statements are dropped and their terminators made `unreachable`.
/// Which call a terminator is (`CallId`): its whole expression, where the compiler writes it,
/// and the function it names.
pub(super) fn call_id(
    tcx: TyCtxt<'_>,
    body: &Body,
    term: &Terminator,
) -> Option<rcbom_facts::CallId> {
    let TerminatorKind::Call { func, .. } = &term.kind else {
        return None;
    };
    let named = match func
        .ty(body.locals())
        .ok()
        .and_then(|t| t.kind_of().rigid().cloned())
    {
        Some(RigidTy::FnDef(def, _)) => path_of(tcx, rustc_internal::internal(tcx, def.def_id())),
        _ => String::new(),
    };
    Some(rcbom_facts::CallId {
        span: crate::names::raw_loc(tcx, rustc_internal::internal(tcx, term.source_info.span)),
        named,
    })
}

/// The structs and enums among a call's type arguments, behind references and slices, by
/// defining path.
pub(super) fn adt_paths<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: rustc_middle::ty::GenericArgsRef<'tcx>,
) -> Vec<String> {
    let mut types = Vec::new();
    for t in args.types() {
        let mut t = t;
        while let rustc_middle::ty::Ref(_, i, _) | rustc_middle::ty::Slice(i) = t.kind() {
            t = *i;
        }
        if let rustc_middle::ty::Adt(adt, _) = t.kind() {
            let p = path_of(tcx, adt.did());
            if !types.contains(&p) {
                types.push(p);
            }
        }
    }
    types
}

/// The operator a method of an operator trait is written as (`Mul::mul`: `*`; `Neg::neg`: a
/// prefix `-`), and whether it is a prefix one.
pub(super) fn operator(
    tcx: TyCtxt<'_>,
    method: rustc_span::def_id::DefId,
) -> Option<(&'static str, bool)> {
    let t = tcx.trait_of_assoc(method)?;
    let name = tcx
        .get_diagnostic_name(t)
        .or_else(|| tcx.lang_items().from_def_id(t).map(|l| l.name()))?;
    Some(match name.as_str() {
        "Add" | "add" => ("+", false),
        "Sub" | "sub" => ("-", false),
        "Mul" | "mul" => ("*", false),
        "Div" | "div" => ("/", false),
        "Rem" | "rem" => ("%", false),
        "BitAnd" | "bitand" => ("&", false),
        "BitOr" | "bitor" => ("|", false),
        "BitXor" | "bitxor" => ("^", false),
        "Shl" | "shl" => ("<<", false),
        "Shr" | "shr" => (">>", false),
        "AddAssign" | "add_assign" => ("+=", false),
        "SubAssign" | "sub_assign" => ("-=", false),
        "MulAssign" | "mul_assign" => ("*=", false),
        "DivAssign" | "div_assign" => ("/=", false),
        "RemAssign" | "rem_assign" => ("%=", false),
        "BitAndAssign" | "bitand_assign" => ("&=", false),
        "BitOrAssign" | "bitor_assign" => ("|=", false),
        "BitXorAssign" | "bitxor_assign" => ("^=", false),
        "ShlAssign" | "shl_assign" => ("<<=", false),
        "ShrAssign" | "shr_assign" => (">>=", false),
        "Neg" | "neg" => ("-", true),
        "Not" | "not" => ("!", true),
        _ => return None,
    })
}

/// The span of an operator's token in the expression `call` it applies (`a * b`): a prefix one
/// starts it; a binary one is the last of its kind outside brackets that follows an operand
/// (`a * b * c` is `(a * b) * c`; the `*` of `a * *b` before `*b` is the binary one).
pub(super) fn operator_span(
    tcx: TyCtxt<'_>,
    call: rustc_span::Span,
    (op, prefix): (&str, bool),
) -> Option<rustc_span::Span> {
    let text = tcx.sess.source_map().span_to_snippet(call).ok()?;
    let at = |i: usize| {
        call.with_lo(call.lo() + rustc_span::BytePos(i as u32))
            .with_hi(call.lo() + rustc_span::BytePos((i + op.len()) as u32))
    };
    if prefix {
        return text.starts_with(op).then(|| at(0));
    }
    let b = text.as_bytes();
    let (mut depth, mut found, mut i) = (0i32, None, 0usize);
    let mut last: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        match c {
            b'"' => {
                // a string literal: skipped whole
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                last = Some(b'"');
                i += 1;
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        if depth == 0 && text[i..].starts_with(op) {
            let after = b.get(i + op.len()).copied();
            // not a longer operator (`*=` for `*`, `<<` for `<`, `&&` for `&`)
            let longer = after.is_some_and(|a| {
                a == b'=' && !op.ends_with('=') || (op.len() == 1 && a == op.as_bytes()[0])
            });
            let operand_before = last.is_some_and(|l| {
                l.is_ascii_alphanumeric()
                    || matches!(l, b'_' | b')' | b']' | b'}' | b'"' | b'?' | b'\'')
            });
            if !longer && operand_before {
                found = Some(i);
                i += op.len();
                last = Some(b' ');
                continue;
            }
        }
        if !c.is_ascii_whitespace() {
            last = Some(c);
        }
        i += 1;
    }
    found.map(at)
}

pub(super) fn live_body(
    tcx: TyCtxt<'_>,
    body: &rustc_public::mir::Body,
) -> rustc_public::mir::Body {
    kept(body, &live_blocks(tcx, body), true)
}

/// The blocks of `body` that are live (`live`), or those that are not: the others emptied.
pub(super) fn kept(
    body: &rustc_public::mir::Body,
    live: &[bool],
    alive: bool,
) -> rustc_public::mir::Body {
    let mut out = body.clone();
    for (b, l) in live.iter().enumerate() {
        if *l != alive {
            out.blocks[b].statements.clear();
            out.blocks[b].terminator.kind = TerminatorKind::Unreachable;
        }
    }
    out
}

/// Which blocks of a body an execution can reach: not those only a branch on a constant leads
/// to.
pub(super) fn live_blocks(tcx: TyCtxt<'_>, body: &rustc_public::mir::Body) -> Vec<bool> {
    let n = body.blocks.len();
    let mut live = vec![false; n];
    let mut work = vec![0usize];
    while let Some(b) = work.pop() {
        if b >= n || live[b] {
            continue;
        }
        live[b] = true;
        let block = &body.blocks[b];
        match &block.terminator.kind {
            TerminatorKind::SwitchInt { discr, targets } => match switch_value(tcx, block, discr) {
                Some(v) => work.push(
                    targets
                        .branches()
                        .find(|(x, _)| *x == v)
                        .map(|(_, t)| t)
                        .unwrap_or(targets.otherwise()),
                ),
                None => work.extend(block.terminator.successors()),
            },
            _ => work.extend(block.terminator.successors()),
        }
    }
    live
}
/// The value a block switches on, when it is a constant: given directly, or assigned to the
/// switched local earlier in the block (`_3 = const false; switchInt(move _3)`).
pub(super) fn switch_value(
    tcx: TyCtxt<'_>,
    block: &rustc_public::mir::BasicBlock,
    discr: &Operand,
) -> Option<u128> {
    let c = match discr {
        Operand::Constant(c) => c.clone(),
        Operand::Copy(p) | Operand::Move(p) if p.projection.is_empty() => {
            let rv = block.statements.iter().rev().find_map(|s| match &s.kind {
                rustc_public::mir::StatementKind::Assign(q, rv)
                    if q.local == p.local && q.projection.is_empty() =>
                {
                    Some(rv)
                }
                _ => None,
            })?;
            match rv {
                Rvalue::Use(Operand::Constant(c), _) => c.clone(),
                // `match MODE` with `const MODE: Mode = Mode::Fast`: the discriminant of the
                // variant the constant the block gave the matched local holds
                Rvalue::Discriminant(q) if q.projection.is_empty() => {
                    let c = block.statements.iter().rev().find_map(|s| match &s.kind {
                        rustc_public::mir::StatementKind::Assign(r, rv)
                            if r.local == q.local && r.projection.is_empty() =>
                        {
                            Some(rv)
                        }
                        _ => None,
                    })?;
                    let Rvalue::Use(Operand::Constant(c), _) = c else {
                        return None;
                    };
                    let k = rustc_internal::internal(tcx, &c.const_);
                    return statics::enum_discriminant(tcx, &k).map(|v| v.to_bits_unchecked());
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    match c.const_.kind() {
        ConstantKind::Allocated(a) => a.read_uint().ok(),
        // a named constant (`if FLAG`), evaluated when it does not depend on generics
        ConstantKind::Unevaluated(_) => {
            use rustc_middle::ty::TypeVisitableExt;
            let k = rustc_internal::internal(tcx, &c.const_);
            if k.ty().has_non_region_param() || !statics::evaluable_const(tcx, &k, None) {
                return None;
            }
            k.try_eval_bits(tcx, rustc_middle::ty::TypingEnv::fully_monomorphized())
        }
        _ => None,
    }
}
pub(super) fn strip_generics(path: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    let mut prev = ' ';
    for ch in path.chars() {
        match ch {
            '<' => depth += 1,
            // (the `>` of a function type's `->` closes nothing: `Map<I, fn(A) -> B>`)
            '>' if prev == '-' => {
                if depth == 0 {
                    out.push(ch);
                }
            }
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
        prev = ch;
    }
    out.replace("::::", "::")
}
/// Does a generic argument that names a KB type stand for a parameter bounded by a trait of
/// a KB crate?
pub(super) fn kb_bounded<'tcx>(
    tcx: TyCtxt<'tcx>,
    did: rustc_span::def_id::DefId,
    args: rustc_middle::ty::GenericArgsRef<'tcx>,
    kb: &dyn Fn(rustc_span::def_id::CrateNum) -> bool,
) -> bool {
    let clauses = tcx.clauses_of(did).instantiate_identity(tcx);
    clauses.clauses.into_iter().any(|c| {
        let Some(tc) = c.skip_norm_wip().as_trait_clause() else {
            return false;
        };
        let tc = tc.skip_binder();
        if !kb(tc.def_id().krate) {
            return false;
        }
        let rustc_middle::ty::Param(p) = tc.self_ty().kind() else {
            return false;
        };
        args.get(p.index as usize)
            .and_then(|a| a.as_type())
            .is_some_and(|t| {
                t.walk().any(|g| {
                    g.as_type().is_some_and(|t| match t.kind() {
                        rustc_middle::ty::Adt(adt, _) => kb(adt.did().krate),
                        _ => false,
                    })
                })
            })
    })
}
impl MirVisitor for Scanner<'_, '_> {
    // a panic loses the call, rvalue or constant it was raised in, not the function: an
    // `async` closure's type is lost this way (`has_unconvertible`); any other panic is a bug,
    // counted as one
    fn visit_terminator(&mut self, term: &Terminator, loc: Location) {
        let before = self.around_at(loc);
        let r = catch_unwind(AssertUnwindSafe(|| self.scan_terminator(term, loc)));
        self.around = before;
        self.caught(r.err(), "a call");
    }

    fn visit_rvalue(&mut self, rv: &Rvalue, loc: Location) {
        let before = self.around_at(loc);
        let r = catch_unwind(AssertUnwindSafe(|| self.scan_rvalue(rv, loc)));
        self.around = before;
        self.caught(r.err(), "a value");
    }

    fn visit_const_operand(&mut self, c: &ConstOperand, loc: Location) {
        let before = self.around_at(loc);
        let r = catch_unwind(AssertUnwindSafe(|| self.scan_const(c, loc)));
        self.around = before;
        self.caught(r.err(), "a constant");
    }
}
impl Scanner<'_, '_> {
    /// The statement or terminator at `loc` becomes the code around what is scanned; what was
    /// before (a constant is scanned inside its statement).
    fn around_at(&mut self, loc: Location) -> Option<rustc_span::Span> {
        let at = rustc_internal::internal(self.cx.tcx, loc.span());
        self.around.replace(at)
    }
}
impl Scanner<'_, '_> {
    pub(super) fn caught(&mut self, panic: Option<Box<dyn std::any::Any + Send>>, what: &str) {
        let Some(e) = panic else {
            return;
        };
        let unconvertible = self.unconvertible || async_closure(&e);
        if !unconvertible {
            self.cx.errors += 1;
        }
        if std::env::var_os("RCBOM_DEBUG").is_some() {
            eprintln!(
                "rcbom-driver: {what} in {} could not be read{}",
                self.owner.name,
                if unconvertible {
                    " (an async closure's type, which rustc_public cannot convert)"
                } else {
                    ""
                }
            );
        }
    }
}
/// A call of `Fn::call`, `FnMut::call_mut` or `FnOnce::call_once` on a trait object (`dyn
/// Fn(..)`, behind a reference or a `Box`).
pub(super) fn dyn_fn_call(
    tcx: TyCtxt<'_>,
    def: &rustc_public::ty::FnDef,
    args: &rustc_public::ty::GenericArgs,
) -> bool {
    fn dynamic(t: &Ty, depth: usize) -> bool {
        match t.kind_of().rigid() {
            Some(RigidTy::Dynamic(..)) => true,
            Some(RigidTy::Ref(_, t, _)) if depth < 4 => dynamic(t, depth + 1),
            Some(RigidTy::Adt(adt, a)) if depth < 4 && adt.is_box() => match a.0.first() {
                Some(GenericArgKind::Type(t)) => dynamic(t, depth + 1),
                _ => false,
            },
            _ => false,
        }
    }
    let did = rustc_internal::internal(tcx, def.def_id());
    let path = path_of(tcx, did);
    matches!(
        path.as_str(),
        "core::ops::function::Fn::call"
            | "core::ops::function::FnMut::call_mut"
            | "core::ops::function::FnOnce::call_once"
    ) && matches!(args.0.first(), Some(GenericArgKind::Type(t)) if dynamic(t, 0))
}
/// The operands a tuple argument was built from (`(a, b)` passed to `Fn::call`), when the body
/// builds it in one statement.
pub(super) fn untuple(body: &Body, tuple: &Operand) -> Option<Vec<Operand>> {
    let (Operand::Copy(p) | Operand::Move(p)) = tuple else {
        return None;
    };
    if !p.projection.is_empty() {
        return None;
    }
    body.blocks
        .iter()
        .flat_map(|b| &b.statements)
        .find_map(|st| match &st.kind {
            StatementKind::Assign(lhs, Rvalue::Aggregate(AggregateKind::Tuple, ops))
                if lhs.local == p.local && lhs.projection.is_empty() =>
            {
                Some(ops.clone())
            }
            _ => None,
        })
}
impl Scanner<'_, '_> {
    pub(super) fn scan_terminator(&mut self, term: &Terminator, loc: Location) {
        self.cur_call = call_id(self.cx.tcx, self.body, term);
        if let TerminatorKind::Call {
            func,
            args: call_args,
            ..
        } = &term.kind
        {
            if self.tier == Tier::Reachable || self.lib_generic {
                self.boundary_edge(func, term);
            }
            if let Ok(ty) = func.ty(self.body.locals())
                && let Some(RigidTy::FnDef(def, args)) = ty.kind_of().rigid()
                && self.interesting(def, args)
            {
                match func {
                    // the callee path's own span (`UnboundKey::new`, `.encrypt`), not the whole
                    // call expression
                    Operand::Constant(c) => {
                        self.record_call(def, args, c.span, Some((call_args, term)))
                    }
                    // a function item held in a place (`let f = Sha256::digest; f(d)`): the call
                    // runs at its callee expression; the function was named where the place got
                    // it
                    _ => match self.origins.callee_name_span(func, term) {
                        Some(named) => self.record_through(def, args, named, call_args, term),
                        None => {
                            if std::env::var_os("RCBOM_DEBUG").is_some() {
                                eprintln!(
                                    "rcbom-driver: call of {} without a position for its callee \
                                     dropped in {}",
                                    def.name(),
                                    self.owner.name
                                );
                            }
                        }
                    },
                }
            } else if let Some((def, args, named)) = self.origins.callee_through_pointer(func)
                && self.interesting(&def, &args)
            {
                // a call through a pointer to a KB function reified here (`h(&SHA256, d)`)
                self.record_through(&def, &args, named, call_args, term);
            } else if let Ok(ty) = func.ty(self.body.locals())
                && matches!(ty.kind_of().rigid(), Some(RigidTy::FnPtr(..)))
            {
                // a pointer whose function is named elsewhere (`(h.f)(..)`, a parameter, a
                // returned pointer): where it comes from, for the analysis to follow to the
                // functions named as values
                // (one whose pointer is not known, or without a callee to place it at, too: a
                // call that may run any function made a pointer)
                let origin = self.origins.of_arg(func, term);
                let (const_args, arg_origins, arg_lens) = self.call_values(call_args, term);
                let tcx = self.cx.tcx;
                let sig = links::pointer_sig(tcx, rustc_internal::internal(tcx, ty)).map(|s| s.1);
                self.push_pointer(origin, const_args, arg_origins, arg_lens, sig, term);
            } else if let Ok(ty) = func.ty(self.body.locals())
                && let Some(RigidTy::FnDef(def, args)) = ty.kind_of().rigid()
                && dyn_fn_call(self.cx.tcx, def, args)
                && let [recv, tuple] = call_args.as_slice()
            {
                // a call through a closure or function boxed as a trait object (`b(&SHA1, d)`
                // with `b: Box<dyn Fn(..)>`): as through a pointer, the object's origin and the
                // call's own arguments (not known when the tuple is not built here)
                let origin = self.origins.of_arg(recv, term);
                let (const_args, arg_origins, arg_lens) = match untuple(self.body, tuple) {
                    Some(untupled) => self.call_values(&untupled, term),
                    None => {
                        let n = match tuple
                            .ty(self.body.locals())
                            .ok()
                            .and_then(|t| t.kind_of().rigid().cloned())
                        {
                            Some(RigidTy::Tuple(ts)) => ts.len(),
                            _ => 0,
                        };
                        (vec![None; n], vec![Origin::Unknown; n], vec![None; n])
                    }
                };
                let tcx = self.cx.tcx;
                let sig = match args.0.first() {
                    Some(GenericArgKind::Type(t)) => {
                        let mut t = rustc_internal::internal(tcx, *t);
                        while let rustc_middle::ty::Ref(_, i, _) = *t.kind() {
                            t = i;
                        }
                        if t.is_box() {
                            t = t.boxed_ty().unwrap_or(t);
                        }
                        links::pointer_sig(tcx, t).map(|s| s.1)
                    }
                    _ => None,
                };
                self.push_pointer(origin, const_args, arg_origins, arg_lens, sig, term);
            }
            for a in call_args {
                self.function_value(a);
            }
        }
        self.super_terminator(term, loc);
        self.cur_call = None;
    }

    /// Functions named as values inside the item's promoted constants (`run(&Holder { f:
    /// digest::digest })`): where they are named, as `scan_rvalue` records it in a body (the
    /// body itself only holds the promoted constant).
    pub(super) fn promoted_values(&mut self, did: rustc_span::def_id::DefId) {
        let tcx = self.cx.tcx;
        if !tcx.is_mir_available(did) || tcx.is_closure_like(did) && !did.is_local() {
            return;
        }
        for p in tcx.promoted_mir(did).iter() {
            let pb: Body = rustc_internal::stable(p);
            for block in &pb.blocks {
                for st in &block.statements {
                    match &st.kind {
                        StatementKind::Assign(
                            _,
                            Rvalue::Cast(
                                CastKind::PointerCoercion(PointerCoercion::ReifyFnPointer(_)),
                                op,
                                _,
                            )
                            | Rvalue::Use(op, _),
                        ) => self.function_value(op),
                        StatementKind::Assign(_, Rvalue::Aggregate(_, ops)) => {
                            for op in ops {
                                self.function_value(op);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    pub(super) fn scan_rvalue(&mut self, rv: &Rvalue, loc: Location) {
        match rv {
            // a function made a pointer, or kept as a value in a struct, a tuple, an array or a
            // local (`Some(blake3::hash)`, `Holder { f: Aes256Gcm::new_from_slice }`): it is
            // named here, whatever calls it later
            Rvalue::Cast(CastKind::PointerCoercion(PointerCoercion::ReifyFnPointer(_)), op, _)
            | Rvalue::Use(op, _) => self.function_value(op),
            Rvalue::Aggregate(_, ops) => {
                for op in ops {
                    self.function_value(op);
                }
            }
            _ => {}
        }
        self.super_rvalue(rv, loc);
    }

    pub(super) fn scan_const(&mut self, c: &ConstOperand, loc: Location) {
        if let ConstantKind::Allocated(a) = c.const_.kind() {
            alloc_statics(a, &mut self.statics, &mut HashSet::new(), 0);
        }
        self.super_const_operand(c, loc);
    }
}

/// The calls and namings, anywhere in the crate's code (function bodies, closures, the values
/// of constants and statics, promoted constants), of its generic functions that no other
/// crate can name, each with the types it gives the function's type parameters
/// (`Links::closed_calls`). Every instance of such a function is made by one of them, so a
/// parameter all of them give one type has that type (rustic_core's private
/// `apply_with_rng(.., rng: &mut impl Rng)`, only ever handed `rand::rng()`). None when a
/// body of the crate cannot be read: the list would not be all.
/// The type parameters of this crate's generic functions that a where-clause bounds by a trait
/// of the crate, each with the types the build implements that trait for
/// (`rcbom_facts::ClosedBound`). A trait with an impl for a type that is not whole (`impl<T>
/// Tr for T`, `for Vec<T>`) bounds nothing to a set, nor does one implemented for more than
/// `MAX_BOUND_TYPES` types: hybrid-array's `ArraySize` is of every size typenum names, and
/// the list under each of the crate's generic functions was 190 MB of facts in every build
/// with it. Of several such traits on one parameter, the one with the fewest types.
pub(crate) fn closed_bounds(tcx: TyCtxt<'_>) -> Vec<rcbom_facts::ClosedBound> {
    /// The types a trait may be implemented for and still bound a parameter to a set: each
    /// is a member an operation on the parameter may be of.
    const MAX_BOUND_TYPES: usize = 64;
    use rustc_hir::def::DefKind;
    use rustc_middle::ty::{self, TypeVisitableExt};
    let read = catch_unwind(AssertUnwindSafe(|| {
        let visible = tcx.effective_visibilities(());
        let mut out: Vec<rcbom_facts::ClosedBound> = Vec::new();
        // a trait's types, read once
        let mut sets: HashMap<rustc_span::def_id::DefId, Option<Vec<TyTree>>> = HashMap::new();
        for l in tcx.mir_keys(()) {
            let did = l.to_def_id();
            if !matches!(tcx.def_kind(did), DefKind::Fn | DefKind::AssocFn)
                || !tcx.generics_of(did).requires_monomorphization(tcx)
            {
                continue;
            }
            let item = path_of(tcx, did);
            for clause in tcx.clauses_of(did).instantiate_identity(tcx).clauses {
                let Some(pred) = clause.skip_norm_wip().as_trait_clause() else {
                    continue;
                };
                let pred = pred.skip_binder();
                let ty::Param(param) = pred.self_ty().kind() else {
                    continue;
                };
                let tr = pred.def_id();
                let Some(local) = tr.as_local() else { continue };
                let types = sets.entry(tr).or_insert_with(|| {
                    let mut types = Vec::new();
                    for i in tcx.all_impls(tr) {
                        let t = tcx.type_of(i).instantiate_identity().skip_norm_wip();
                        if t.has_non_region_param() {
                            return None;
                        }
                        let tree = ty_tree(tcx, &rustc_internal::stable(t), 0);
                        if !types.contains(&tree) {
                            types.push(tree);
                        }
                        if types.len() > MAX_BOUND_TYPES {
                            return None;
                        }
                    }
                    (!types.is_empty()).then_some(types)
                });
                let Some(types) = types.clone() else { continue };
                let bound = rcbom_facts::ClosedBound {
                    item: item.clone(),
                    param: param.name.to_string(),
                    trait_path: path_of(tcx, tr),
                    open: visible.is_exported(local),
                    types,
                };
                match out
                    .iter_mut()
                    .find(|b| b.item == bound.item && b.param == bound.param)
                {
                    Some(b) if b.types.len() > bound.types.len() => *b = bound,
                    Some(_) => {}
                    None => out.push(bound),
                }
            }
        }
        out
    }));
    read.unwrap_or_default()
}

pub(crate) fn closed_calls(tcx: TyCtxt<'_>) -> Vec<rcbom_facts::ClosedCall> {
    use rustc_hir::def::DefKind;
    use rustc_middle::mir::visit::Visitor;
    use rustc_middle::ty::TypeVisitableExt;
    use rustc_middle::{mir, ty};
    struct V<'tcx> {
        tcx: TyCtxt<'tcx>,
        /// the function whose body is read
        caller: String,
        out: Vec<rcbom_facts::ClosedCall>,
    }
    impl<'tcx> Visitor<'tcx> for V<'tcx> {
        fn visit_const_operand(&mut self, c: &mir::ConstOperand<'tcx>, _: mir::Location) {
            let ty::FnDef(did, gargs) = *c.const_.ty().kind() else {
                return;
            };
            let gargs = gargs.skip_binder();
            let tcx = self.tcx;
            let Some(local) = did.as_local() else {
                return;
            };
            let generics = tcx.generics_of(did);
            if !generics.requires_monomorphization(tcx)
                || tcx.effective_visibilities(()).is_exported(local)
            {
                return;
            }
            let mut args = Vec::new();
            for i in 0..generics.count() {
                let p = generics.param_at(i, tcx);
                if !matches!(p.kind, ty::GenericParamDefKind::Type { .. }) {
                    continue;
                }
                let Some(t) = gargs.get(i).and_then(|a| a.as_type()) else {
                    return;
                };
                // (whole, or a parameter of the caller's whole: what that one is)
                let tree = (!t.has_non_region_param() || matches!(t.kind(), ty::Param(_)))
                    .then(|| ty_tree(tcx, &rustc_internal::stable(t), 0));
                args.push(rcbom_facts::ClosedArg {
                    param: p.name.to_string(),
                    ty: tree,
                });
            }
            let call = rcbom_facts::ClosedCall {
                callee: path_of(tcx, did),
                caller: self.caller.clone(),
                args,
            };
            if !call.args.is_empty() && !self.out.contains(&call) {
                self.out.push(call);
            }
        }
    }
    let mut v = V {
        tcx,
        caller: String::new(),
        out: Vec::new(),
    };
    for l in tcx.mir_keys(()) {
        let did = l.to_def_id();
        let read = catch_unwind(AssertUnwindSafe(|| {
            v.caller = path_of(tcx, tcx.typeck_root_def_id(did));
            // (a constant's or a static's value is evaluated, by the compiler's own test of
            // which bodies are; any other is compiled: a function's, a closure's, the by-move
            // body made for an `async` closure. A constructor has no body written)
            if matches!(tcx.def_kind(did), DefKind::Ctor(..)) {
                return;
            }
            match tcx.hir_body_const_context(*l) {
                Some(
                    rustc_hir::ConstContext::Const { .. } | rustc_hir::ConstContext::Static(_),
                ) => v.visit_body(tcx.mir_for_ctfe(did)),
                _ => {
                    if tcx.is_mir_available(did) {
                        v.visit_body(tcx.optimized_mir(did))
                    }
                }
            }
            for p in tcx.promoted_mir(did).iter() {
                v.visit_body(p);
            }
        }));
        if read.is_err() {
            return Vec::new();
        }
    }
    v.out
}
