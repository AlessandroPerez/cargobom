//! Is the secret of a key exchange only ever used together with one that a KEM gave? Then the
//! exchange is half of a hybrid: who can break it alone learns nothing
//! (`rcbom_facts::Mixed`).
//!
//! Two questions are asked, of which each is answered on its safe side:
//! - where may the secret of the exchange go? What `Flow` says, which follows everything that
//!   may hold it, is asked again; but a hash or a key derivation that also takes the secret of
//!   a KEM ends the way, and one that does not is no use yet: what comes of it is followed;
//! - what does such a call certainly take? The secret of a KEM is followed through a function
//!   from its start, for each way it is called, and is in a place only where it is on every
//!   path to there, whole: a part of an array, an element, what a function not listed gives
//!   back are not it. A place written again no longer has it.
//!
//! What a derivation gives back is not the secret, though it depends on it: it may be made to be
//! sent. So a secret that goes through one derivation, and with what that gives into the next,
//! is not found to be mixed.
//!
//! Whether the KEM is post-quantum is for the analysis to say, which knows its algorithm.

use super::*;
use rcbom_facts::{CallId, Mixed, MixedAt};
use rustc_public::mir::{BorrowKind, RawPtrKind};

/// The secrets a place holds, whole: of each of the sets, one (which, may depend on the path).
type Secrets = BTreeSet<BTreeSet<usize>>;
/// What of a value holds secrets.
type Parts = BTreeMap<Path, Secrets>;
type Held = BTreeMap<(Local, Path), Secrets>;
/// What a function is given, by argument.
type Given = BTreeMap<(usize, Path), Secrets>;

/// A place: a local, the fields read of it, and whether it is only a part of that (an element).
type At = (Local, Path, bool);

/// What a function does with what it is given.
#[derive(Default)]
struct Summary {
    returned: Parts,
    /// In what its arguments refer to, when it returns.
    written: Given,
    /// What each call in it is given, by block.
    calls: HashMap<usize, Given>,
}

#[derive(Default)]
pub(super) struct Hybrid {
    /// Are the uses of a secret asked for that are not together with a KEM's?
    pub(super) on: bool,
    found: BTreeSet<MixedAt>,
    /// The calls that took the secret, and with which a KEM's was not found.
    unseen: BTreeSet<CallId>,
    secrets: Vec<CallId>,
    /// The functions that call a KEM, by themselves or through others.
    makes: HashSet<Instance>,
    done: HashMap<(Instance, Given), Rc<Summary>>,
    running: HashSet<(Instance, Given)>,
    aliases: HashMap<Instance, Rc<HashMap<Local, At>>>,
}

fn last(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path)
}

/// On both of two paths: the sets of both, and for one of each side the two together.
fn meet(a: &Secrets, b: &Secrets) -> Secrets {
    const MANY: usize = 4;
    let mut out: Secrets = a.intersection(b).cloned().collect();
    if out.is_empty() && a.len() <= MANY && b.len() <= MANY {
        for x in a {
            out.extend(b.iter().map(|y| x | y));
        }
    }
    out
}

/// Is a value of the type one that others may be written through?
fn lends(t: ty::Ty<'_>) -> bool {
    t.walk().filter_map(|a| a.as_type()).any(|t| {
        matches!(
            t.kind(),
            ty::Ref(_, _, ty::Mutability::Mut) | ty::RawPtr(_, ty::Mutability::Mut)
        )
    })
}

/// Does the type name a lifetime: may it hold a reference of what it was made of?
fn borrows(t: ty::Ty<'_>) -> bool {
    t.walk().any(|a| a.as_region().is_some())
}

impl Hybrid {
    pub(super) fn new(w: &Walker<'_, '_>) -> Self {
        let tcx = w.cx.tcx;
        let gives = |i: &&Instance| {
            let did = rustc_internal::internal(tcx, i.def.def_id());
            let name = tcx.opt_item_name(did);
            w.cx.kb_crate(did.krate)
                && name.is_some_and(|n| {
                    origins::of_hybrid("encapsulates", n.as_str())
                        || origins::of_hybrid("decapsulates", n.as_str())
                })
        };
        let mut work: Vec<Instance> = w.seen.iter().filter(gives).copied().collect();
        let mut makes = HashSet::new();
        while let Some(i) = work.pop() {
            for c in w.callers.get(&i).into_iter().flatten() {
                if makes.insert(*c) {
                    work.push(*c);
                }
            }
        }
        Hybrid {
            makes,
            ..Hybrid::default()
        }
    }
}

impl<'tcx> Flow<'_, '_, 'tcx> {
    /// Where the secret that the call gives goes together with a KEM's, and where else.
    pub(super) fn mixed(&mut self, at: &Value, body: &Body, block: usize) -> Option<Mixed> {
        if self.hybrid.makes.is_empty() {
            return None;
        }
        self.forget();
        self.hybrid.on = true;
        self.hybrid.found.clear();
        self.hybrid.unseen.clear();
        self.outputs(at, body, block, usize::MAX, &Vec::new(), true);
        self.follow();
        self.work = Default::default();
        self.hybrid.on = false;
        // (what a function that calls itself is given differs from one time to the next)
        if !self.again.is_empty() {
            self.open
                .insert("it goes through a function that calls itself".into());
        }
        let at = std::mem::take(&mut self.hybrid.found);
        let (uses, open) = (
            std::mem::take(&mut self.uses),
            std::mem::take(&mut self.open),
        );
        (!at.is_empty()).then(|| Mixed {
            at: at.into_iter().collect(),
            uses: certain(uses),
            open: open.into_iter().collect(),
            unseen: std::mem::take(&mut self.hybrid.unseen)
                .into_iter()
                .collect(),
        })
    }

    /// The value is given to a call into the crypto set: is that all there is to say?
    pub(super) fn mixes(
        &mut self,
        v: &Value,
        body: &Body,
        block: usize,
        kind: &UseKind,
        span: rustc_span::Span,
        sure: bool,
    ) -> bool {
        let UseKind::Call { arg, .. } = kind else {
            return false;
        };
        let term = &body.blocks[block].terminator;
        let Some(call) = call_id(self.tcx, body, term) else {
            return false;
        };
        let name = last(&call.named).to_string();
        if !self.hybrid.on || !origins::of_hybrid("mixes", &name) {
            return false;
        }
        let given = self.given(v.inst, v.from);
        let summary = self.summary(v.inst, given);
        let with: BTreeSet<Vec<CallId>> = summary
            .calls
            .get(&block)
            .into_iter()
            .flatten()
            .filter(|((_, path), _)| path.is_empty())
            .flat_map(|(_, s)| s)
            .map(|s| s.iter().map(|k| self.hybrid.secrets[*k].clone()).collect())
            .collect();
        if with.is_empty() {
            self.hybrid.unseen.insert(call);
            self.outputs(v, body, block, *arg, &Vec::new(), sure);
        } else {
            let given = self.use_of(v.inst, kind.clone(), span, sure);
            let with = with.into_iter().collect();
            self.hybrid.found.insert(MixedAt { call, given, with });
        }
        true
    }

    /// Is the function one that only writes over what it is given (`Zeroize::zeroize`, and the
    /// `Drop` of what calls it)? Asked where a secret is followed to where it is used.
    pub(super) fn clears(&self, did: DefId) -> bool {
        let tcx = self.tcx;
        self.hybrid.on
            && origins::of_hybrid("clears", tcx.crate_name(did.krate).as_str())
            && tcx
                .opt_item_name(did)
                .is_some_and(|n| matches!(n.as_str(), "zeroize" | "drop"))
    }

    /// What a function is given by the way it was come into: nothing that is known, where that is
    /// not one call.
    fn given(&mut self, inst: Instance, from: Option<usize>) -> Given {
        let Some(from) = from else {
            return Given::new();
        };
        let e = self.entered[from].clone();
        if e.stmt.is_some() || self.again.contains_key(&from) {
            return Given::new();
        }
        let outer = self.given(e.inst, e.from);
        let summary = self.summary(e.inst, outer);
        let Some(given) = summary.calls.get(&e.block) else {
            return Given::new();
        };
        if !e.by_std {
            return self.arguments(inst, given);
        }
        // (a closure run by what it was handed to has what it captured)
        let Some(b) = self.body(e.inst) else {
            return Given::new();
        };
        let TerminatorKind::Call { args, .. } = &b.body.blocks[e.block].terminator.kind else {
            return Given::new();
        };
        let runs = |a: &Operand| a.ty(b.body.locals()).ok().and_then(|t| self.runs(t));
        let mut of = (0..args.len()).filter(|j| runs(&args[*j]) == Some(inst));
        let (Some(j), None) = (of.next(), of.next()) else {
            return Given::new();
        };
        let own = given.iter().filter(|((k, p), _)| *k == j && !p.is_empty());
        own.map(|((_, p), s)| ((0, p.clone()), s.clone())).collect()
    }

    /// The arguments of a call as the function called has them: a closure's are in a tuple.
    fn arguments(&self, callee: Instance, given: &Given) -> Given {
        if !self.tcx.is_closure_like(self.did(&callee)) {
            return given.clone();
        }
        let of = |((i, p), s): (&(usize, Path), &Secrets)| match (i, p.split_first()) {
            (0, _) => Some(((0, p.clone()), s.clone())),
            (1, Some((k, rest))) => Some(((1 + k, rest.to_vec()), s.clone())),
            _ => None,
        };
        given.iter().filter_map(of).collect()
    }

    /// The place a reference that is assigned once refers to, by the local that holds it.
    fn aliases(&mut self, inst: Instance, b: &Indexed) -> Rc<HashMap<Local, At>> {
        if let Some(a) = self.hybrid.aliases.get(&inst) {
            return a.clone();
        }
        // (a function that gives back what it was lent asks this of those it calls)
        self.hybrid.aliases.insert(inst, Rc::default());
        let body = &b.body;
        let mut times: HashMap<Local, usize> = HashMap::new();
        for l in 1..=body.arg_locals().len() {
            times.insert(l, 1);
        }
        for block in &body.blocks {
            let of = block.statements.iter().filter_map(|s| match &s.kind {
                StatementKind::Assign(p, _) if p.projection.is_empty() => Some(p.local),
                _ => None,
            });
            for l in of.chain(match &block.terminator.kind {
                TerminatorKind::Call { destination: d, .. } if d.projection.is_empty() => {
                    Some(d.local)
                }
                _ => None,
            }) {
                *times.entry(l).or_default() += 1;
            }
        }
        let once = |l: Local| times.get(&l) == Some(&1);
        let mut out: HashMap<Local, At> = HashMap::new();
        for block in &body.blocks {
            for s in &block.statements {
                let StatementKind::Assign(dst, rv) = &s.kind else {
                    continue;
                };
                let p = match rv {
                    Rvalue::Ref(_, _, p)
                    | Rvalue::AddressOf(_, p)
                    | Rvalue::Reborrow(_, _, p)
                    | Rvalue::CopyForDeref(p)
                    | Rvalue::Use(Operand::Copy(p) | Operand::Move(p), _)
                    | Rvalue::Cast(_, Operand::Copy(p) | Operand::Move(p), _) => p,
                    _ => continue,
                };
                let refers = self.ty_of(body, dst.local).builtin_deref(true).is_some();
                if dst.projection.is_empty() && once(dst.local) && refers {
                    let taken = matches!(
                        rv,
                        Rvalue::Ref(..) | Rvalue::AddressOf(..) | Rvalue::Reborrow(..)
                    );
                    if let Some(at) = self.target(body, p, taken) {
                        out.insert(dst.local, at);
                    }
                }
            }
            let TerminatorKind::Call {
                func,
                args,
                destination,
                ..
            } = &block.terminator.kind
            else {
                continue;
            };
            let refers = self
                .ty_of(body, destination.local)
                .builtin_deref(true)
                .is_some();
            if !destination.projection.is_empty() || !once(destination.local) || !refers {
                continue;
            }
            let Some((named, callee)) = self.called(body, func) else {
                continue;
            };
            let did = callee.map_or(named, |c| self.did(&c));
            let (arg, path, part) = if self.outside(inst, did) {
                let name = self.tcx.item_name(named);
                let itself = self.gives_itself(inst, body, did, name.as_str(), args, destination);
                if !itself && !origins::of_hybrid("views", name.as_str()) {
                    continue;
                }
                // (`v[..]` is all of it)
                let all = itself
                    || args.get(1).is_none_or(|a| {
                        let t = a.ty(body.locals()).ok();
                        let t = t.map(|t| rustc_internal::internal(self.tcx, t));
                        t.and_then(|t| t.ty_adt_def())
                            .is_some_and(|a| path_of(self.tcx, a.did()).ends_with("::RangeFull"))
                    });
                (0, Path::new(), !all)
            } else {
                let Some(c) = callee.filter(|c| *c != inst) else {
                    continue;
                };
                let Some(own) = self.body(c) else { continue };
                let of = self.aliases(c, &own);
                let ret = (rustc_public::mir::RETURN_LOCAL, Path::new(), false);
                let Some((l, p, part)) = through(&of, ret) else {
                    continue;
                };
                if l == 0 || l > own.body.arg_locals().len() || self.tcx.is_closure_like(did) {
                    continue;
                }
                (l - 1, p, part)
            };
            if let Some(Operand::Copy(p) | Operand::Move(p)) = args.get(arg)
                && let Some((l, q, element)) = self.target(body, p, false)
            {
                let at = (l, joined(&q, &path), part || element);
                out.insert(destination.local, at);
            }
        }
        // (one that is assigned again refers to something else then)
        let changes = |l: &Local| {
            !once(*l) && self.ty_of(body, *l).builtin_deref(true).is_some() || !once(*l) && *l == 0
        };
        loop {
            let ends = |at: &At| through(&out, at.clone()).is_none_or(|(l, ..)| changes(&l));
            let lost: Vec<Local> = out
                .iter()
                .filter(|(_, at)| ends(at))
                .map(|(l, _)| *l)
                .collect();
            if lost.is_empty() {
                break;
            }
            for l in lost {
                out.remove(&l);
            }
        }
        let out = Rc::new(out);
        self.hybrid.aliases.insert(inst, out.clone());
        out
    }

    /// Does a hash give back the reference it was given of itself, to be told more
    /// (`h.update(a).update(b)`)?
    fn gives_itself(
        &self,
        inst: Instance,
        body: &Body,
        did: DefId,
        name: &str,
        args: &[Operand],
        destination: &MirPlace,
    ) -> bool {
        let crypto = self.crypto(inst, did);
        let made = self.ty_of(body, destination.local);
        let same = |a: &Operand| {
            let t = a.ty(body.locals()).ok();
            let t = t.map(|t| rustc_internal::internal(self.tcx, t));
            t.is_some_and(|t| {
                t.is_mutable_ptr()
                    && made.is_mutable_ptr()
                    && t.builtin_deref(true) == made.builtin_deref(true)
            })
        };
        crypto && origins::of_hybrid("absorbs", name) && args.first().is_some_and(same)
    }

    /// The place a reference taken of `p` refers to, or one that is `p`: not where it is behind
    /// a reference that a field holds, which may be another one later.
    fn target(&self, body: &Body, p: &MirPlace, taken: bool) -> Option<At> {
        let deref = |e: &ProjectionElem| matches!(e, ProjectionElem::Deref);
        let inner = p.projection.iter().skip(1).any(deref);
        let copied = !taken && !p.projection.is_empty() && !p.projection.iter().all(deref);
        if inner || copied {
            return None;
        }
        Some(self.at(body, p))
    }

    fn at(&self, body: &Body, p: &MirPlace) -> At {
        let (l, path) = self.fields(body, p);
        let part = p.projection.iter().any(|e| {
            !matches!(
                e,
                ProjectionElem::Deref | ProjectionElem::Field(..) | ProjectionElem::Downcast(_)
            )
        });
        let part = part || !whole(&path);
        (l, path, part)
    }

    /// The fields read of a local, as `Flow::place` has them, but for the one field of a type that
    /// has no other: a `Zeroizing<T>`, an array of an algorithm's, is what it holds.
    fn fields(&self, body: &Body, p: &MirPlace) -> (Local, Path) {
        let mut path = Path::new();
        let mut t = self.ty_of(body, p.local);
        let mut variant = 0;
        for e in &p.projection {
            match e {
                ProjectionElem::Deref => {
                    t = t.builtin_deref(true).or(t.boxed_ty()).unwrap_or(t);
                }
                ProjectionElem::Field(f, of) => {
                    if self.sides(t).is_some() {
                        path.push(SIDE + variant / VARIANT - 1);
                    } else if !self.holder(t) && !t.ty_adt_def().is_some_and(|a| self.thin(a)) {
                        path.push(variant + f);
                    }
                    variant = 0;
                    t = rustc_internal::internal(self.tcx, of);
                }
                ProjectionElem::Downcast(v) => variant = self.variant(v),
                ProjectionElem::Index(_) | ProjectionElem::ConstantIndex { .. } => {
                    t = t.builtin_index().unwrap_or(t);
                }
                _ => {}
            }
        }
        (p.local, path)
    }

    fn thin(&self, a: ty::AdtDef<'tcx>) -> bool {
        let empty = |f: &ty::FieldDef| {
            let t = self
                .tcx
                .type_of(f.did)
                .instantiate_identity()
                .skip_norm_wip();
            t.is_phantom_data()
        };
        a.is_struct() && a.all_fields().filter(|f| !empty(f)).count() == 1
    }

    /// The field an operand of an aggregate becomes.
    fn made_of(&self, kind: &AggregateKind, k: usize) -> Path {
        if let AggregateKind::Adt(def, ..) = kind {
            let did = rustc_internal::internal(self.tcx, def.def_id());
            if self.thin(self.tcx.adt_def(did)) {
                return Path::new();
            }
        }
        self.field(kind, k)
    }

    /// The function a call names, and the one it runs.
    fn called(&self, body: &Body, func: &Operand) -> Option<(DefId, Option<Instance>)> {
        match func.ty(body.locals()).ok()?.kind_of().rigid() {
            Some(RigidTy::FnDef(d, a)) => {
                let callee = Instance::resolve(*d, a).ok();
                let callee = callee.filter(|c| matches!(c.kind, InstanceKind::Item));
                Some((rustc_internal::internal(self.tcx, d.def_id()), callee))
            }
            _ => None,
        }
    }

    /// Is it a function of the standard library or of the crypto set, of which the knowledge
    /// base's lists say what is known?
    fn outside(&self, from: Instance, did: DefId) -> bool {
        self.w.cx.std_crate(did.krate) || self.crypto(from, did)
    }

    /// Of the crypto set, seen from the code that calls it?
    fn crypto(&self, from: Instance, did: DefId) -> bool {
        self.enters_crypto(from, did.krate) || self.w.cx.stop_crate(did.krate)
    }

    fn summary(&mut self, inst: Instance, given: Given) -> Rc<Summary> {
        const MANY: usize = 20_000;
        if given.is_empty() && !self.hybrid.makes.contains(&inst) {
            return Rc::default();
        }
        let key = (inst, given);
        if let Some(s) = self.hybrid.done.get(&key) {
            return s.clone();
        }
        if self.hybrid.running.len() >= MAX_CALLS
            || self.hybrid.done.len() >= MANY
            || self.hybrid.running.iter().any(|(i, _)| *i == inst)
        {
            return Rc::default();
        }
        let Some(b) = self.body(inst) else {
            return Rc::default();
        };
        self.hybrid.running.insert(key.clone());
        let s = Rc::new(self.run(inst, &b, &key.1));
        self.hybrid.running.remove(&key);
        self.hybrid.done.insert(key, s.clone());
        s
    }

    /// Follow what a function is given, and the secrets of the KEMs it calls, through its body.
    fn run(&mut self, inst: Instance, b: &Indexed, given: &Given) -> Summary {
        let body = &b.body;
        let aliases = self.aliases(inst, b);
        let start: Held = given
            .iter()
            .map(|((i, p), s)| ((i + 1, p.clone()), s.clone()))
            .collect();
        let mut into: Vec<Option<Held>> = vec![None; body.blocks.len()];
        into[0] = Some(start);
        let mut work = VecDeque::from([0]);
        let mut out = Summary::default();
        let mut returned: Option<Held> = None;
        // (each time a block is come to again it holds less: the last time is the one that counts)
        while let Some(k) = work.pop_front() {
            let mut held = into[k].clone().unwrap_or_default();
            for s in &body.blocks[k].statements {
                if let StatementKind::Assign(dst, rv) = &s.kind {
                    self.assign(&mut held, body, &aliases, dst, rv);
                }
            }
            let term = &body.blocks[k].terminator;
            if let TerminatorKind::Call { .. } = &term.kind {
                let given = self.call(&mut held, inst, body, &aliases, term);
                if given.is_empty() {
                    out.calls.remove(&k);
                } else {
                    out.calls.insert(k, given);
                }
            }
            for next in term.successors() {
                let now = match &into[next] {
                    None => held.clone(),
                    Some(was) => both(was, &held),
                };
                if into[next].as_ref() != Some(&now) {
                    into[next] = Some(now);
                    if !work.contains(&next) {
                        work.push_back(next);
                    }
                }
            }
        }
        for (k, block) in body.blocks.iter().enumerate() {
            if !matches!(block.terminator.kind, TerminatorKind::Return) {
                continue;
            }
            let Some(mut held) = into[k].clone() else {
                continue;
            };
            for s in &block.statements {
                if let StatementKind::Assign(dst, rv) = &s.kind {
                    self.assign(&mut held, body, &aliases, dst, rv);
                }
            }
            // (a reference returned: what it refers to)
            let ret = (rustc_public::mir::RETURN_LOCAL, Path::new(), false);
            for (p, s) in read(&held, &aliases, ret) {
                held.insert((rustc_public::mir::RETURN_LOCAL, p), s);
            }
            returned = Some(match returned {
                None => held,
                Some(r) => both(&r, &held),
            });
        }
        let params = body.arg_locals().len();
        for ((l, p), s) in returned.unwrap_or_default() {
            if l == rustc_public::mir::RETURN_LOCAL {
                out.returned.insert(p, s);
            } else if l <= params {
                out.written.insert((l - 1, p), s);
            }
        }
        out
    }

    fn assign(
        &mut self,
        held: &mut Held,
        body: &Body,
        aliases: &HashMap<Local, At>,
        dst: &MirPlace,
        rv: &Rvalue,
    ) {
        let known = dst.projection.is_empty() && aliases.contains_key(&dst.local);
        let from = |h: &Held, o: &Operand| match o {
            Operand::Copy(p) | Operand::Move(p) => read(h, aliases, self.at(body, p)),
            _ => Parts::new(),
        };
        let mut lent: Vec<At> = Vec::new();
        let mut lend = |o: &Operand| {
            if let Operand::Copy(p) | Operand::Move(p) = o
                && o.ty(body.locals())
                    .is_ok_and(|t| lends(rustc_internal::internal(self.tcx, t)))
            {
                lent.push(self.at(body, p));
            }
        };
        let mut parts = Parts::new();
        match rv {
            Rvalue::Use(o, _) | Rvalue::Cast(_, o, _) => {
                lend(o);
                parts = from(held, o);
            }
            Rvalue::Repeat(o, _) => {
                parts = from(held, o);
                parts.retain(|p, _| p.is_empty());
            }
            Rvalue::Ref(_, _, p)
            | Rvalue::AddressOf(_, p)
            | Rvalue::Reborrow(_, _, p)
            | Rvalue::CopyForDeref(p) => {
                parts = read(held, aliases, self.at(body, p));
                let writes = match rv {
                    Rvalue::Ref(_, k, _) => matches!(k, BorrowKind::Mut { .. }),
                    Rvalue::AddressOf(k, _) => matches!(k, RawPtrKind::Mut),
                    _ => true,
                };
                if writes {
                    lent.push(self.at(body, p));
                }
            }
            Rvalue::Aggregate(kind, ops) => {
                for (k, o) in ops.iter().enumerate() {
                    lend(o);
                    let field = self.made_of(kind, k);
                    let array = matches!(kind, AggregateKind::Array(_));
                    // (several fields that are not told apart; a marker holds nothing)
                    let marker = |o: &Operand| {
                        o.ty(body.locals())
                            .is_ok_and(|t| rustc_internal::internal(self.tcx, t).is_phantom_data())
                    };
                    let several = ops.iter().filter(|o| !marker(o)).count() > 1;
                    if field.is_empty() && !array && several {
                        continue;
                    }
                    for (p, s) in from(held, o) {
                        // (an element's field is not that of all elements)
                        if !array || p.is_empty() {
                            parts.entry(joined(&field, &p)).or_default().extend(s);
                        }
                    }
                }
            }
            _ => {}
        }
        // (a reference that is followed by name is the place itself, and written as such)
        if known {
            return;
        }
        for at in lent {
            write(held, aliases, at, Parts::new());
        }
        write(held, aliases, self.at(body, dst), parts);
    }

    /// What a call does to what is held. Gives what it is given.
    fn call(
        &mut self,
        held: &mut Held,
        inst: Instance,
        body: &Body,
        aliases: &HashMap<Local, At>,
        term: &rustc_public::mir::Terminator,
    ) -> Given {
        let TerminatorKind::Call {
            func,
            args,
            destination,
            ..
        } = &term.kind
        else {
            return Given::new();
        };
        let tcx = self.tcx;
        let ats: Vec<Option<At>> = args
            .iter()
            .map(|a| match a {
                Operand::Copy(p) | Operand::Move(p) => Some(self.at(body, p)),
                _ => None,
            })
            .collect();
        let types: Vec<Option<ty::Ty<'tcx>>> = args
            .iter()
            .map(|a| {
                let t = a.ty(body.locals()).ok()?;
                Some(rustc_internal::internal(tcx, t))
            })
            .collect();
        let mut given = Given::new();
        for (i, at) in ats.iter().enumerate() {
            for (p, s) in at.iter().flat_map(|a| read(held, aliases, a.clone())) {
                given.insert((i, p), s);
            }
        }
        let made = destination.ty(body.locals()).ok();
        let made = made.map(|t| rustc_internal::internal(tcx, t));
        let mut returned = Parts::new();
        // what is written into what an argument refers to: nothing of it is known, unless said
        let mut written: BTreeMap<usize, Parts> = BTreeMap::new();
        let mut kept: BTreeSet<usize> = BTreeSet::new();
        for (i, t) in types.iter().enumerate() {
            if t.is_some_and(lends) {
                written.insert(i, Parts::new());
            }
        }
        let called = self.called(body, func);
        let first = |i: usize| given.get(&(i, Path::new())).cloned();
        if let Some((named, callee)) = called {
            let did = callee.map_or(named, |c| self.did(&c));
            let name = tcx.item_name(named);
            let name = name.as_str();
            let crypto = |d: DefId| self.crypto(inst, d);
            let is = |list: &str| origins::of_hybrid(list, name);
            // (`x.into()` is the function it runs)
            let runs = self.w.cx.std_crate(did.krate) && is("passes");
            let own = callee.filter(|_| !self.outside(inst, did) || runs);
            if crypto(did) && (is("encapsulates") || is("decapsulates")) {
                if let Some(path) = made.and_then(|t| self.secret(t, did, is("encapsulates")))
                    && let Some(call) = call_id(tcx, body, term)
                {
                    let all = &mut self.hybrid.secrets;
                    let k = all.iter().position(|c| *c == call).unwrap_or_else(|| {
                        all.push(call);
                        all.len() - 1
                    });
                    returned.insert(path, BTreeSet::from([BTreeSet::from([k])]));
                }
            } else if crypto(did) && is("absorbs") {
                // the state of a hash or of a derivation has all it was given
                let all: Secrets = (0..args.len()).filter_map(first).flatten().collect();
                if !all.is_empty() {
                    if let Some(p) = made.and_then(|t| self.payload(t)) {
                        returned.insert(p, all.clone());
                    }
                    if let Some(w) = written.get_mut(&0) {
                        w.insert(Path::new(), all);
                    }
                }
            } else if self.outside(inst, did)
                && (is("appends") || is("copies"))
                && written.contains_key(&0)
            {
                if let Some(w) = written.get_mut(&0) {
                    let all = first(1);
                    if is("appends") {
                        w.extend(first(0).map(|s| (Path::new(), s)));
                    }
                    if let Some(s) = all {
                        w.entry(Path::new()).or_default().extend(s);
                    }
                }
            } else if (self.outside(inst, did) || self.w.cx.impl_crate(did.krate) && own.is_none())
                && is("keeps")
            {
                if let (Some(Some(from)), Some(to)) = (types.first(), made) {
                    returned = self.same(&given, *from, to);
                }
            } else if let Some(c) = own.filter(|c| *c != inst)
                && let Some(b) = self.body(c)
            {
                let closure = tcx.is_closure_like(did);
                let of = self.arguments(c, &given);
                let s = self.summary(c, of);
                returned = s.returned.clone();
                // (arrays of the crates that algorithms are made of convert by casts)
                if returned.is_empty()
                    && self.w.cx.impl_crate(did.krate)
                    && is("keeps")
                    && let (Some(Some(from)), Some(to)) = (types.first(), made)
                {
                    returned = self.same(&given, *from, to);
                }
                if !closure && !b.body.blocks.is_empty() {
                    for (i, w) in &mut written {
                        let plain = types[*i].is_some_and(|t| {
                            t.builtin_deref(true).is_some_and(|t| !lends(t)) && t.is_mutable_ptr()
                        });
                        if !plain {
                            continue;
                        }
                        for ((j, p), s) in &s.written {
                            if j == i {
                                w.insert(p.clone(), s.clone());
                            }
                        }
                    }
                }
            }
            let known =
                destination.projection.is_empty() && aliases.contains_key(&destination.local);
            if known {
                // (lent on, by a function that does nothing else: `v.as_mut_slice()`)
                if self.outside(inst, did) && !is("absorbs") {
                    kept.extend(written.keys().copied());
                }
            } else if made.is_some_and(borrows) {
                // (what it gives back may write there later)
                written.values_mut().for_each(BTreeMap::clear);
            }
            for (i, w) in written {
                if let Some(at) = ats[i].clone().filter(|_| !kept.contains(&i)) {
                    write(held, aliases, at, w);
                }
            }
            if !known {
                write(held, aliases, self.at(body, destination), returned);
            }
        } else {
            for i in written.into_keys() {
                if let Some(at) = ats[i].clone() {
                    write(held, aliases, at, Parts::new());
                }
            }
            write(held, aliases, self.at(body, destination), Parts::new());
        }
        given
    }

    /// Where the content of a value is that may be an error instead.
    fn payload(&self, t: ty::Ty<'tcx>) -> Option<Path> {
        match self.sides(t) {
            Some(s) => {
                let inner = self.payload(s[0])?;
                Some(joined(&[SIDE], &inner))
            }
            None => (!t.is_unit()).then(Path::new),
        }
    }

    /// Where a KEM's function gives the shared secret: beside the ciphertext it makes, in the
    /// order its crate has them.
    fn secret(&self, t: ty::Ty<'tcx>, did: DefId, encapsulates: bool) -> Option<Path> {
        let mut path = self.payload(t)?;
        if encapsulates {
            let name = self.tcx.crate_name(did.krate);
            if origins::of_hybrid("secret_first", name.as_str()) {
                path.push(0);
            } else if origins::of_hybrid("secret_second", name.as_str()) {
                path.push(1);
            } else {
                return None;
            }
        }
        Some(path)
    }

    /// What of the first argument is in what a function gives back that keeps all of it.
    fn same(&self, given: &Given, from: ty::Ty<'tcx>, to: ty::Ty<'tcx>) -> Parts {
        let peeled = |mut t: ty::Ty<'tcx>| {
            t = t.peel_refs();
            let mut path = Path::new();
            if let Some(s) = self.sides(t) {
                path.push(SIDE);
                t = s[0].peel_refs();
            }
            (path, t)
        };
        let ((out_of, a), (into, b)) = (peeled(from), peeled(to));
        let foreign = |t: ty::Ty<'tcx>| {
            self.contents(t).iter().all(|t| {
                t.ty_adt_def().is_some_and(|d| {
                    self.w.cx.kb_crate(d.did().krate) || self.w.cx.stop_crate(d.did().krate)
                })
            })
        };
        let mut out = Parts::new();
        for ((i, p), s) in given {
            let Some(rest) = p.strip_prefix(out_of.as_slice()).filter(|_| *i == 0) else {
                continue;
            };
            // (another type's fields are not its own; what the program makes of it is not read)
            if self.contents(a) == self.contents(b) || rest.is_empty() && foreign(b) {
                out.insert(joined(&into, rest), s.clone());
            }
        }
        out
    }
}

/// The place that a reference followed by name stands for.
fn through(aliases: &HashMap<Local, At>, at: At) -> Option<At> {
    let (mut l, mut path, mut part) = at;
    for _ in 0..32 {
        let Some((m, p, element)) = aliases.get(&l) else {
            return Some((l, path, part));
        };
        path = joined(p, &path);
        part |= element | !whole(&path);
        l = *m;
    }
    None
}

fn read(held: &Held, aliases: &HashMap<Local, At>, at: At) -> Parts {
    let Some((l, path, false)) = through(aliases, at) else {
        return Parts::new();
    };
    held.iter()
        .filter(|((m, _), _)| *m == l)
        .filter_map(|((_, p), s)| Some((p.strip_prefix(path.as_slice())?.to_vec(), s.clone())))
        .collect()
}

/// A place is written: what it held, what is in it and what it is in no longer hold what they did.
fn write(held: &mut Held, aliases: &HashMap<Local, At>, at: At, parts: Parts) {
    let Some((l, path, part)) = through(aliases, at) else {
        return;
    };
    held.retain(|(m, p), _| *m != l || !p.starts_with(&path) && !path.starts_with(p));
    for (p, s) in parts {
        let p2 = joined(&path, &p);
        if whole(&p2) && !s.is_empty() && (!part || p.is_empty()) {
            held.insert((l, p2), s);
        }
    }
}

/// What is held on both of two paths.
fn both(a: &Held, b: &Held) -> Held {
    a.iter()
        .filter_map(|(k, s)| {
            let m = meet(s, b.get(k)?);
            (!m.is_empty()).then(|| (k.clone(), m))
        })
        .collect()
}
