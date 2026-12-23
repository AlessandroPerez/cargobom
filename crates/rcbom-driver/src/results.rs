//! Where the result of a hash or of a random draw goes (`rcbom_facts::ResultOf`): what the
//! analysis reads the purpose of the operation from. An encryption or a signature says by itself
//! what it is for; a digest is a key, an authenticator, a file name or the key of a cache by what
//! is done with it.
//!
//! The value is followed from the call that makes it, forwards, through the instances the walk
//! reached: into the functions it is handed to, back to the call it came in by, into what is
//! written through a reference, and along the values computed from it. Places are a local and the
//! fields read of it.
//!
//! Two things are said of what is found, and each needs another proof (`Since`).
//!
//! "Only the key of a map" is said where every use is known, so that none may be missed. Nothing
//! is assumed of a function that is not read:
//! - the standard library is not entered. Every call of it hands the value on to all it can
//!   write (`Flow::outputs`). It is a use where the knowledge base says that its module acts on
//!   something else than its arguments (`[results] effects`), where it answers with a truth
//!   value or an order, and where it has nothing to write the value into;
//! - a call into the crypto set is always a use, and hands the value on likewise;
//! - what is not followed (a pointer to a function, a static, a trait object's method, code
//!   that is not Rust's, too long a search) is said (`ResultOf::open`).
//!
//! "The key of an encryption" is said of a use the value certainly comes to (`ResultUse::sure`):
//! by steps that keep its fields apart, that give back the content and not what depends on it (a
//! length, an index), and that write it before it is read. What only may hold it goes on being
//! followed, for the first question's sake.

mod hybrid;

use super::*;
use rcbom_facts::{ResultOf, ResultUse, UseKind};
use rustc_hir::def::DefKind;
use rustc_middle::ty;
use rustc_public::mir::{AggregateKind, BinOp, Local, Place as MirPlace, ProjectionElem, UnOp};
use rustc_public::ty::Ty as PublicTy;
use rustc_span::def_id::DefId;
use std::rc::Rc;

/// The fields read of a local, outermost first: those of the program's types, of tuples and of
/// what closures capture. The standard library's types are what they hold (`Some(x)` is `x`, a
/// lock what it guards), so that a path means the same before and after a call of it. But the
/// two sides of a `Result` and of a `ControlFlow` are fields (`SIDE`): what a function returns
/// is not in the error it returns instead. A dereference and an element are not told apart from
/// what they are of.
type Path = Vec<usize>;

/// A field of a variant is numbered from (the variant + 1) times this.
const VARIANT: usize = 1 << 24;

/// What a closure returns or a future resolves to, as a field of the closure or the future.
const RESULT: usize = usize::MAX;
/// What a container was given to find its elements by, as a field of the container.
const KEY: usize = usize::MAX - 1;
/// The variants of `Result` and `ControlFlow`, as fields of them: `Ok` and `Continue` are this one,
/// `Err` and `Break` the next.
const SIDE: usize = usize::MAX - 16;
/// Longer paths are cut, which makes them the whole of what the first fields name.
const MAX_PATH: usize = 8;
/// Values followed for one call at most.
const MAX_VALUES: usize = 20_000;
/// Calls inside one another that returns are matched with.
const MAX_CALLS: usize = 40;
/// Uses kept for one call at most: what more would say is that it is not known.
const MAX_USES: usize = 64;

/// A value that holds the result, or is computed from it.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Value {
    inst: Instance,
    local: Local,
    path: Path,
    /// It was written there through a reference: what the reference points to has it too.
    written: bool,
    /// How the value came into the function, where from a caller: it goes back there alone.
    from: Option<usize>,
    since: Since,
}

/// From where in the body the value is certainly in its place (a block and the statement it is
/// there before, or `END`), where it certainly is: every step that led to it carries the value
/// itself, field by field, to what is written before it is read. None where it may be there: all
/// that can be written by a call that is not read may have it, and one field of a type may be
/// taken for another. That a use is there for security is said of the first alone; that all are
/// harmless, of both.
type Since = Option<(usize, usize)>;

/// After the call that ends the block.
const END: usize = usize::MAX;
/// From the start of the function: a parameter.
const START: (usize, usize) = (0, 0);

/// Where a function was entered with the value: by the call that ends the block, or by the
/// statement that builds the closure.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Entered {
    inst: Instance,
    block: usize,
    stmt: Option<usize>,
    /// The call runs the function on what it was given (`iter.map(f)`), and is not one of it.
    by_std: bool,
    /// How the value came into that function.
    from: Option<usize>,
    depth: usize,
}

/// Is the type that of code with what it captured?
fn is_code(t: &ty::Ty<'_>) -> bool {
    t.is_closure() || t.is_coroutine() || t.is_coroutine_closure()
}

/// Is the type one that the other is made of?
fn within<'tcx>(t: ty::Ty<'tcx>, of: ty::Ty<'tcx>) -> bool {
    t.walk().filter_map(|a| a.as_type()).any(|t| t == of)
}

/// What a type is made of, through references and the standard library's types.
#[derive(PartialEq)]
enum Leaf<'tcx> {
    /// An index, a length, a range, a truth value: where, or how much.
    Place,
    Bytes,
    Of(ty::Ty<'tcx>),
}

/// The code of the program's that a call of the standard library runs on what it is given.
enum Ran<'tcx> {
    Nothing,
    /// Functions handed to it, with the types of what they are given and return.
    Gives(Vec<ty::Ty<'tcx>>),
    /// Methods of the program's types.
    Unknown,
}

/// What a function asks of a type it does not know, by its bounds.
enum Asks {
    Nothing,
    /// To be printed.
    Prints,
    More,
}

/// A body, with the blocks that name each local.
struct Indexed {
    body: Body,
    /// The statements (block, index) and terminators (block, none) by local.
    at: HashMap<Local, Vec<(usize, Option<usize>)>>,
    /// The statements (block, index) and calls (block, `END`) that write a local anew, or end it.
    ends: HashMap<Local, Vec<(usize, usize, Vec<usize>)>>,
}

/// Where a value is in a body: the blocks it is there at the start of, and where it began.
struct Live {
    start: Vec<bool>,
    since: (usize, usize),
    ends: Vec<(usize, usize)>,
}

impl Live {
    fn at(&self, block: usize, i: usize) -> bool {
        // (what ends it may read it: `x = f(x)`)
        let to = |from: usize| {
            !self
                .ends
                .iter()
                .any(|(b, e)| *b == block && (from..i).contains(e))
        };
        self.start[block] && to(0)
            || self.since.0 == block && self.since.1 != END && self.since.1 <= i && to(self.since.1)
    }
}

struct Flow<'w, 'a, 'tcx> {
    w: &'w Walker<'a, 'tcx>,
    tcx: TyCtxt<'tcx>,
    bodies: HashMap<Instance, Option<Rc<Indexed>>>,
    seen: HashSet<Value>,
    /// Each of them without where it began: is it certain?
    known: HashMap<Value, bool>,
    /// Those still to follow: first the certain ones, then those that only may hold it, each in
    /// the order they were found, so that what a limit leaves out is the farthest of the latter.
    work: [VecDeque<Value>; 2],
    entered: Vec<Entered>,
    entered_at: HashMap<Entered, usize>,
    /// For a call entered from inside itself, the other ways its function was in.
    again: HashMap<usize, BTreeSet<usize>>,
    /// What has left by each way in.
    left: HashMap<usize, Vec<Value>>,
    referring: std::cell::RefCell<HashMap<ty::Ty<'tcx>, bool>>,
    /// The types of the standard library with two sides.
    two_sided: std::cell::RefCell<HashMap<DefId, bool>>,
    /// The program's own implementations of traits that the standard library calls, by the type.
    by_std: HashMap<DefId, Vec<Instance>>,
    /// The functions each one of the standard library calls, in the walk.
    std_calls: HashMap<Instance, Vec<Instance>>,
    /// Those outside it that one of its functions comes to, by itself or through others of it.
    runs_of: HashMap<Instance, Option<Rc<HashSet<Instance>>>>,
    uses: BTreeSet<ResultUse>,
    open: BTreeSet<String>,
    hybrid: hybrid::Hybrid,
}

/// The locals a place reads as indices (`table[i]`).
fn indices(p: &MirPlace) -> impl Iterator<Item = Local> + '_ {
    p.projection.iter().filter_map(|e| match e {
        ProjectionElem::Index(l) => Some(*l),
        _ => None,
    })
}

/// What of the place read, at `used`, holds the value at `held` of the same local: the fields
/// below the one read, or all of it.
fn part(held: &[usize], used: &[usize]) -> Option<Path> {
    if held.starts_with(used) {
        Some(held[used.len()..].to_vec())
    } else {
        used.starts_with(held).then(Vec::new)
    }
}

fn joined(a: &[usize], b: &[usize]) -> Path {
    let mut out: Path = a.iter().chain(b).copied().collect();
    out.truncate(MAX_PATH);
    out
}

/// Is a path one that was not cut?
fn whole(p: &[usize]) -> bool {
    p.len() < MAX_PATH
}

fn index(body: Body) -> Indexed {
    struct Locals(HashSet<Local>);
    impl MirVisitor for Locals {
        fn visit_local(
            &mut self,
            l: &Local,
            _: rustc_public::mir::visit::PlaceContext,
            _: Location,
        ) {
            self.0.insert(*l);
        }
        fn visit_place(
            &mut self,
            p: &MirPlace,
            _: rustc_public::mir::visit::PlaceContext,
            _: Location,
        ) {
            self.0.insert(p.local);
            self.0.extend(indices(p));
        }
        fn visit_var_debug_info(&mut self, _: &rustc_public::mir::VarDebugInfo) {}
    }
    let mut at: HashMap<Local, Vec<(usize, Option<usize>)>> = HashMap::new();
    for (b, block) in body.blocks.iter().enumerate() {
        for (i, s) in block.statements.iter().enumerate() {
            if let StatementKind::Assign(..) = &s.kind {
                let mut v = Locals(HashSet::new());
                v.visit_statement(
                    s,
                    rustc_public::mir::visit::statement_location(&body, &b, i),
                );
                for l in v.0 {
                    at.entry(l).or_default().push((b, Some(i)));
                }
            }
        }
        let mut v = Locals(HashSet::new());
        let end = rustc_public::mir::visit::terminator_location(&body, &b);
        v.visit_terminator(&block.terminator, end);
        if matches!(block.terminator.kind, TerminatorKind::Return) {
            v.0.insert(rustc_public::mir::RETURN_LOCAL);
        }
        for l in v.0 {
            at.entry(l).or_default().push((b, None));
        }
    }
    Indexed {
        body,
        at,
        ends: HashMap::new(),
    }
}

impl<'tcx> Flow<'_, '_, 'tcx> {
    /// Is the type one of the standard library's, which is taken for what it holds?
    fn holder(&self, t: ty::Ty<'tcx>) -> bool {
        t.ty_adt_def()
            .is_some_and(|a| self.w.cx.std_crate(a.did().krate))
    }

    fn ty_of(&self, body: &Body, l: Local) -> ty::Ty<'tcx> {
        rustc_internal::internal(self.tcx, body.locals()[l].ty)
    }

    fn place(&self, body: &Body, p: &MirPlace) -> (Local, Path) {
        let mut path = Path::new();
        if p.projection.is_empty() {
            return (p.local, path);
        }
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
                    } else if !self.holder(t) {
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
        path.truncate(MAX_PATH);
        (p.local, path)
    }

    fn read(&self, body: &Body, o: &Operand) -> Option<(Local, Path)> {
        match o {
            Operand::Copy(p) | Operand::Move(p) => Some(self.place(body, p)),
            _ => None,
        }
    }

    /// What the fields of a variant are numbered from.
    fn variant(&self, v: &rustc_public::ty::VariantIdx) -> usize {
        (rustc_internal::internal(self.tcx, v).as_usize() + 1) * VARIANT
    }

    /// The field an operand of an aggregate becomes.
    fn field(&self, kind: &AggregateKind, k: usize) -> Path {
        match kind {
            AggregateKind::Array(_) | AggregateKind::RawPtr(..) => Vec::new(),
            AggregateKind::Adt(def, v, ..) => {
                let did = rustc_internal::internal(self.tcx, def.def_id());
                let of = self.tcx.adt_def(did);
                if self.two_sided(did) {
                    vec![SIDE + self.variant(v) / VARIANT - 1]
                } else if self.w.cx.std_crate(did.krate) || of.is_union() {
                    Vec::new()
                } else if of.is_enum() {
                    vec![self.variant(v) + k]
                } else {
                    vec![k]
                }
            }
            _ => vec![k],
        }
    }

    /// What a type holds, through references and the standard library's types: the program's
    /// types, tuples, closures, trait objects, and the containers that find by a key.
    fn contents(&self, t: ty::Ty<'tcx>) -> Vec<ty::Ty<'tcx>> {
        let mut out = Vec::new();
        let mut work = vec![t];
        while let Some(t) = work.pop() {
            match t.kind() {
                ty::Ref(_, of, _) | ty::RawPtr(of, _) | ty::Array(of, _) | ty::Slice(of) => {
                    work.push(*of);
                }
                ty::Adt(a, args) if self.w.cx.std_crate(a.did().krate) => {
                    if origins::of_results("keyed", &path_of(self.tcx, a.did()))
                        && !out.contains(&t)
                    {
                        out.push(t);
                    }
                    work.extend(args.types());
                }
                ty::Tuple(ts) if ts.is_empty() => {}
                ty::Adt(..)
                | ty::Tuple(..)
                | ty::Closure(..)
                | ty::Coroutine(..)
                | ty::CoroutineClosure(..)
                | ty::Dynamic(..)
                    if !out.contains(&t) =>
                {
                    out.push(t);
                }
                _ => {}
            }
        }
        out
    }

    fn two_sided(&self, d: DefId) -> bool {
        if !self.w.cx.std_crate(d.krate) {
            return false;
        }
        *self.two_sided.borrow_mut().entry(d).or_insert_with(|| {
            matches!(
                path_of(self.tcx, d).as_str(),
                "core::result::Result" | "core::ops::control_flow::ControlFlow"
            )
        })
    }

    /// What the two sides of a `Result` or a `ControlFlow` hold, in the order of the variants.
    fn sides(&self, t: ty::Ty<'tcx>) -> Option<[ty::Ty<'tcx>; 2]> {
        let ty::Adt(a, args) = t.kind() else {
            return None;
        };
        if !self.two_sided(a.did()) {
            return None;
        }
        let side = |v: usize| {
            let f = a.variants()[rustc_abi::VariantIdx::from_usize(v)]
                .fields
                .iter()
                .next()?;
            Some(f.ty(self.tcx, args).skip_norm_wip())
        };
        Some([side(0)?, side(1)?])
    }

    /// The sides of the one such type a type is or holds, through references and the standard
    /// library's types.
    fn fallible(&self, t: ty::Ty<'tcx>) -> Option<[ty::Ty<'tcx>; 2]> {
        let (mut found, mut work) = (None, vec![t]);
        while let Some(t) = work.pop() {
            match t.kind() {
                ty::Ref(_, of, _) | ty::RawPtr(of, _) | ty::Array(of, _) | ty::Slice(of) => {
                    work.push(*of);
                }
                ty::Adt(a, args) if self.w.cx.std_crate(a.did().krate) => match self.sides(t) {
                    Some(s) if found.is_some_and(|f| f != s) => return None,
                    Some(s) => found = Some(s),
                    None => work.extend(args.types()),
                },
                _ => {}
            }
        }
        found
    }

    /// Can a value of the type, on a side of a `Result`, hold what a call was given? Not where
    /// it has no content, and not the errors that say only how a call failed.
    fn blank(&self, t: ty::Ty<'tcx>) -> bool {
        let tcx = self.tcx;
        tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(t))
            .is_ok_and(|l| l.is_zst())
            || t.ty_adt_def()
                .is_some_and(|a| origins::of_results("errors", &path_of(tcx, a.did())))
            || self.empty(t)
    }

    /// Does a function of the standard library that is given the value on one side of a `Result`
    /// give none of it back? Its signature says so where the side is of a type it knows nothing
    /// of (`E` of `Result::<T, E>::ok`), which its result does not name. All it can do with an
    /// `E` is what it asks of the type: with a `FnOnce(E) -> T` make a `T` of it, with a `Debug`
    /// no more than print it.
    fn drops_side(&self, def: DefId, from: usize, rest: &[usize]) -> bool {
        let tcx = self.tcx;
        let Some(k) = rest.first().filter(|k| (SIDE..SIDE + 2).contains(*k)) else {
            return false;
        };
        if !self.w.cx.std_crate(def.krate)
            || !matches!(tcx.def_kind(def), DefKind::Fn | DefKind::AssocFn)
        {
            return false;
        }
        let sig = tcx.fn_sig(def).instantiate_identity().skip_binder();
        let sides = sig
            .inputs()
            .get(from)
            .and_then(|t| self.sides(t.peel_refs()));
        let Some(side) = sides
            .map(|s| s[k - SIDE])
            .filter(|t| matches!(t.kind(), ty::Param(_)))
        else {
            return false;
        };
        let names = |t: ty::Ty<'tcx>| t.walk().any(|a| a.as_type() == Some(side));
        if names(sig.output()) {
            return false;
        }
        // (a text it prints one into would be of no type parameter)
        let (mut apart, mut work) = (true, vec![sig.output()]);
        while let Some(t) = work.pop() {
            match t.kind() {
                ty::Param(_) => {}
                ty::Ref(_, of, _) => work.push(*of),
                ty::Tuple(of) => work.extend(of.iter()),
                ty::Adt(a, args) if a.is_enum() && self.w.cx.std_crate(a.did().krate) => {
                    work.extend(args.types());
                }
                _ => apart = false,
            }
        }
        match self.asks(def, names) {
            Asks::Nothing => true,
            Asks::Prints => apart,
            Asks::More => false,
        }
    }

    /// What a function asks of the types `names` says yes to (type parameters of its own): all
    /// it can do with their values, but to move and drop them. (A type a closure returns is one
    /// it is given values of: what is done with those it had before is not in it.)
    fn asks(&self, def: DefId, names: impl Fn(ty::Ty<'tcx>) -> bool) -> Asks {
        let tcx = self.tcx;
        let mut all = Asks::Nothing;
        for c in tcx.clauses_of(def).instantiate_identity(tcx).clauses {
            let Some(t) = c.skip_norm_wip().as_trait_clause() else {
                continue;
            };
            let t = t.skip_binder().trait_ref;
            if !t.args.types().any(&names) {
                continue;
            }
            match path_of(tcx, t.def_id).as_str() {
                "core::marker::Sized"
                | "core::marker::MetaSized"
                | "core::marker::PointeeSized"
                | "core::marker::Destruct" => {}
                "core::fmt::Debug" | "core::fmt::Display" => all = Asks::Prints,
                _ => return Asks::More,
            }
        }
        all
    }

    /// Can a function of the standard library, called with `args`, write into what it is given
    /// for its argument `j`? Not through a reference inside a type it knows nothing of
    /// (`Result<usize, E>::and_then` cannot write into the trait object an `E` has).
    fn writes(&self, def: DefId, args: ty::GenericArgsRef<'tcx>, j: usize) -> bool {
        let tcx = self.tcx;
        if !self.w.cx.std_crate(def.krate)
            || !matches!(tcx.def_kind(def), DefKind::Fn | DefKind::AssocFn)
        {
            return true;
        }
        let known = tcx.mk_args_from_iter(args.iter().enumerate().map(|(i, a)| {
            let is = |t: ty::Ty<'tcx>| {
                t.walk()
                    .filter_map(|a| a.as_type())
                    .any(|t| matches!(t.kind(), ty::Param(p) if p.index as usize == i))
            };
            match a.as_type() {
                Some(t)
                    if t.is_sized(tcx, ty::TypingEnv::fully_monomorphized())
                        && !matches!(self.asks(def, is), Asks::More) =>
                {
                    tcx.types.unit.into()
                }
                _ => a,
            }
        }));
        let sig = tcx.instantiate_bound_regions_with_erased(
            tcx.fn_sig(def).instantiate(tcx, known).skip_normalization(),
        );
        tcx.try_normalize_erasing_regions(
            ty::TypingEnv::fully_monomorphized(),
            ty::Unnormalized::new_wip(sig),
        )
        .ok()
        .and_then(|sig| sig.inputs().get(j).copied())
        .is_none_or(|t| self.refers_to(t))
    }

    /// The type of what holds the value, in one of type `t` where its fields are `rest`: past
    /// the sides, and what a closure returns.
    fn holding(&self, rest: &[usize], t: ty::Ty<'tcx>) -> ty::Ty<'tcx> {
        let (mut rest, mut t) = (rest, t.peel_refs());
        while let Some((k, more)) = rest.split_first() {
            let next = match *k {
                RESULT => self.returned(t),
                k if (SIDE..SIDE + 2).contains(&k) => self.fallible(t).map(|s| s[k - SIDE]),
                _ => None,
            };
            let Some(next) = next else { break };
            (rest, t) = (more, next.peel_refs());
        }
        t
    }

    /// The path without the sides it begins with, the type that is left, and what the sides
    /// not taken hold. A path that is lost is one to nowhere certain (`false`).
    fn unsided(
        &self,
        rest: &[usize],
        t: ty::Ty<'tcx>,
    ) -> (Path, ty::Ty<'tcx>, Vec<ty::Ty<'tcx>>, bool) {
        let (mut rest, mut t, mut others) = (rest.to_vec(), t, Vec::new());
        while let Some(k) = rest.first().filter(|k| (SIDE..SIDE + 2).contains(k)) {
            let Some(sides) = self.fallible(t) else {
                return (Vec::new(), t, others, false);
            };
            others.push(sides[1 - (k - SIDE)]);
            t = sides[k - SIDE];
            rest.remove(0);
        }
        (rest, t, others, true)
    }

    /// The side (or sides, one in the other) of a value of type `to` that holds what a call was
    /// given in a value of type `of`, with the type there; without one where that is not known.
    /// None where no side can hold it. `others`: what the sides hold where it was not, which
    /// come out as they were unless the code run makes them (`ran`).
    fn sided(
        &self,
        of: ty::Ty<'tcx>,
        to: ty::Ty<'tcx>,
        others: &[ty::Ty<'tcx>],
        ran: &Ran<'tcx>,
    ) -> Option<(Path, Option<ty::Ty<'tcx>>)> {
        let of = of.peel_refs();
        let as_it_was = |t: ty::Ty<'tcx>| {
            let t = t.peel_refs();
            t != of
                && others.iter().any(|o| o.peel_refs() == t)
                && !within(of, t)
                && match ran {
                    Ran::Nothing => true,
                    Ran::Gives(g) => !g.iter().any(|g| within(*g, t)),
                    Ran::Unknown => false,
                }
        };
        let (mut path, mut to) = (Path::new(), to);
        if as_it_was(to) {
            return None;
        }
        while let Some(sides) = self.fallible(to) {
            // (an error that has it already is one the program made of it)
            let may = sides.map(|t| (!self.blank(t) || t == of) && !as_it_was(t));
            // (`ok_or`: what an `Option` holds)
            let has = sides.map(|t| within(t, of) || within(of, t.peel_refs()));
            let k = match (may, has) {
                ([false, false], _) => return None,
                ([true, false], _) => 0,
                ([false, true], _) => 1,
                (_, [true, false]) => 0,
                (_, [false, true]) => 1,
                _ => return Some((path, None)),
            };
            path.push(SIDE + k);
            to = sides[k];
        }
        Some((path, Some(to)))
    }

    /// The fields that hold the value in what a function of the standard library makes of type
    /// `to`, where those of what it was given, of type `of`, are `rest`: the same where the type
    /// they are of comes out as it was, all of it otherwise. None for what a closure captured,
    /// which only the closure's own code reads, and where nothing of the type can hold it.
    /// `ran`: the code of the program that ran on it. Beside them: is it certain that these
    /// fields hold it, of all that can?
    fn kept(
        &self,
        rest: &Path,
        of: ty::Ty<'tcx>,
        to: ty::Ty<'tcx>,
        ran: &Ran<'tcx>,
    ) -> Option<(Path, bool)> {
        // what a closure captured, where the closure does not come out
        if rest.first().is_some_and(|k| *k < SIDE) {
            let (a, d) = (self.contents(of), self.contents(to));
            if !a.is_empty() && a.iter().all(is_code) && !d.iter().any(|t| a.contains(t)) {
                return None;
            }
        }
        // what the one function there returns comes out as it is
        if rest.first() == Some(&RESULT) {
            let code: Vec<ty::Ty<'tcx>> = self
                .contents(of)
                .into_iter()
                .filter(|t| is_code(t))
                .collect();
            if let [c] = code[..]
                && !self.contents(to).contains(&c)
                && let Some(g) = self.returned(c)
                && within(to, g)
                && let Some((path, true)) = self.kept(&rest[1..].to_vec(), g, to, &Ran::Nothing)
            {
                return Some((path, true));
            }
        }
        let (rest, of, others, found) = self.unsided(rest, of);
        match self.sided(of, to, &others, ran)? {
            (path, None) => Some((path, false)),
            (path, Some(to)) => {
                // (`map_err(f)` leaves alone what is not of a type `f` is given or returns)
                let ran = match ran {
                    Ran::Nothing => false,
                    Ran::Gives(g) => to != of || g.iter().any(|g| within(*g, to)),
                    Ran::Unknown => true,
                };
                let (rest, sure) = self.kept_in(&rest, of, to, ran)?;
                Some((joined(&path, &rest), found && sure))
            }
        }
    }

    fn kept_in(
        &self,
        rest: &Path,
        of: ty::Ty<'tcx>,
        to: ty::Ty<'tcx>,
        ran: bool,
    ) -> Option<(Path, bool)> {
        let (a, d) = (self.contents(of), self.contents(to));
        let Some(first) = rest.first() else {
            // (a type of the program's made of it has it somewhere; an algorithm's, a key, is
            // all made of it)
            let all = d.iter().all(|t| a.contains(t) || self.algorithm(*t));
            return Some((Vec::new(), all && !ran));
        };
        let comes_out = !d.is_empty() && d.iter().all(|t| a.contains(t));
        let whole = Some((Vec::new(), false));
        let same = Some((rest.clone(), true));
        match *first {
            RESULT => {
                let runs = |t: &ty::Ty<'tcx>| is_code(t) || matches!(t.kind(), ty::Dynamic(..));
                if comes_out && d.iter().any(runs) {
                    same
                } else {
                    whole
                }
            }
            KEY => {
                let keyed = |t: &ty::Ty<'tcx>| self.holder(*t);
                if comes_out && d.iter().any(keyed) && !ran {
                    same
                } else {
                    whole
                }
            }
            _ if !a.is_empty() && a.iter().all(is_code) => same,
            _ if comes_out && !ran && !a.iter().any(is_code) => same,
            _ => whole,
        }
    }

    /// Is the type an algorithm's: a key, a digest, an array of its bytes?
    fn algorithm(&self, t: ty::Ty<'tcx>) -> bool {
        t.ty_adt_def().is_some_and(|d| {
            let k = d.did().krate;
            self.w.cx.kb_crate(k) || self.w.cx.impl_crate(k)
        })
    }

    /// What a closure returns or a future resolves to.
    fn returned(&self, t: ty::Ty<'tcx>) -> Option<ty::Ty<'tcx>> {
        match t.kind() {
            ty::Closure(_, args) => {
                let sig = args.as_closure().sig();
                Some(self.tcx.instantiate_bound_regions_with_erased(sig).output())
            }
            ty::Coroutine(_, args) => Some(args.as_coroutine().return_ty()),
            _ => None,
        }
    }

    /// Does what a function of the standard library gives, of type `to`, hold what it was given,
    /// of type `of`, and not only depend on it: a length, an index, a truth value? What both are
    /// made of says so, and for one number made of another the function.
    fn carries(&self, path: &str, of: ty::Ty<'tcx>, to: ty::Ty<'tcx>) -> bool {
        let (a, d) = (self.leaves(of), self.leaves(to));
        let says = |l: &Leaf<'tcx>| !matches!(l, Leaf::Place);
        if !a.iter().any(says) || !d.is_empty() && !d.iter().any(says) {
            return false;
        }
        a.iter().filter(|l| says(l)).any(|l| d.contains(l)) || origins::of_results("carries", path)
    }

    fn leaves(&self, t: ty::Ty<'tcx>) -> Vec<Leaf<'tcx>> {
        let (mut out, mut work) = (Vec::new(), vec![t]);
        while let Some(t) = work.pop() {
            let l = match t.kind() {
                ty::Ref(_, of, _) | ty::RawPtr(of, _) | ty::Array(of, _) | ty::Slice(of) => {
                    work.push(*of);
                    continue;
                }
                ty::Bool | ty::Char => Leaf::Place,
                ty::Uint(ty::UintTy::Usize) | ty::Int(ty::IntTy::Isize) => Leaf::Place,
                ty::Uint(ty::UintTy::U8) | ty::Str => Leaf::Bytes,
                ty::Adt(a, args) if self.w.cx.std_crate(a.did().krate) => {
                    let path = path_of(self.tcx, a.did());
                    if path.starts_with("core::ops::range::") {
                        Leaf::Place
                    } else if origins::of_results("texts", &path) {
                        Leaf::Bytes
                    } else {
                        work.extend(args.types());
                        if args.types().next().is_some() {
                            continue;
                        }
                        Leaf::Of(t)
                    }
                }
                ty::Tuple(ts) => {
                    work.extend(ts.iter());
                    continue;
                }
                // (an algorithm's array of bytes)
                ty::Adt(..) if self.algorithm(t) => Leaf::Bytes,
                _ => Leaf::Of(t),
            };
            if !out.contains(&l) {
                out.push(l);
            }
        }
        out
    }

    /// Does a call of a function of crate `k` go into the crypto set? A crate's calls of its own
    /// functions do not, whatever the knowledge base says of it: the boundary check has none of
    /// them, and they are read as any other code is (`age` mixes two secrets in a function of
    /// its own).
    fn enters_crypto(&self, from: Instance, k: rustc_span::def_id::CrateNum) -> bool {
        self.w.cx.kb_crate(k) && self.did(&from).krate != k
    }

    /// The functions outside the standard library that run when a value of the type is dropped.
    fn on_drop(&mut self, t: ty::Ty<'tcx>) -> Vec<Instance> {
        let tcx = self.tcx;
        if !t.needs_drop(tcx, ty::TypingEnv::fully_monomorphized()) {
            return Vec::new();
        }
        let glue = Instance::resolve_drop_in_place(rustc_internal::stable(t));
        let mut out: Vec<Instance> = self
            .run_by(glue)
            .iter()
            .flat_map(|r| r.iter().copied())
            .filter(|f| {
                let k = rustc_internal::internal(tcx, f.def.def_id()).krate;
                !self.w.cx.stop_crate(k)
            })
            .collect();
        out.sort_by_key(|i| i.mangled_name());
        out
    }

    /// The type a method's implementation is of.
    fn self_of(&self, f: Instance) -> Option<ty::Ty<'tcx>> {
        self_type(self.tcx, f)
    }

    /// The value, in `rest` of a value of type `t`, is dropped with it.
    fn dropped(&mut self, v: &Value, block: usize, t: ty::Ty<'tcx>, rest: &Path) {
        for f in self.on_drop(t) {
            if self.clears(self.did(&f)) {
                continue;
            }
            let Some(of) = self.self_of(f) else { continue };
            let to = self.enter(v.inst, (block, None), true, v.from);
            let path = self.kept(rest, t, of, &Ran::Nothing).unwrap_or_default().0;
            self.put(f, 1, path, false, to, None);
        }
    }

    /// Before another result is followed.
    fn forget(&mut self) {
        self.seen.clear();
        self.known.clear();
        self.entered.clear();
        self.entered_at.clear();
        self.again.clear();
        self.left.clear();
        self.uses.clear();
        self.open.clear();
    }

    fn body(&mut self, inst: Instance) -> Option<Rc<Indexed>> {
        if let Some(b) = self.bodies.get(&inst) {
            return b.clone();
        }
        let tcx = self.tcx;
        let b = catch_unwind(AssertUnwindSafe(|| {
            inst.body().map(|b| {
                let mut b = index(live_body(tcx, &b));
                b.ends = self.ends(&b.body);
                Rc::new(b)
            })
        }))
        .ok()
        .flatten();
        self.bodies.insert(inst, b.clone());
        b
    }

    /// Where the locals of a body are written anew, all of them or a field, or end.
    fn ends(&self, body: &Body) -> HashMap<Local, Vec<(usize, usize, Path)>> {
        let mut out: HashMap<Local, Vec<(usize, usize, Path)>> = HashMap::new();
        let mut end = |p: &MirPlace, block: usize, i: usize| {
            let fields = |e: &&ProjectionElem| matches!(e, ProjectionElem::Field(..));
            let (l, path) = self.place(body, p);
            // (an element is not all of the array, nor a field that is not told apart all of its
            // type)
            if path.len() == p.projection.iter().filter(fields).count()
                && p.projection.iter().all(|e| {
                    matches!(
                        e,
                        ProjectionElem::Field(..)
                            | ProjectionElem::Deref
                            | ProjectionElem::Downcast(_)
                    )
                })
            {
                out.entry(l).or_default().push((block, i, path));
            }
        };
        for (b, block) in body.blocks.iter().enumerate() {
            for (i, s) in block.statements.iter().enumerate() {
                match &s.kind {
                    StatementKind::Assign(p, _) => end(p, b, i),
                    StatementKind::StorageDead(l) => end(&(*l).into(), b, i),
                    _ => {}
                }
            }
            if let TerminatorKind::Call { destination, .. } = &block.terminator.kind {
                end(destination, b, END);
            }
        }
        out
    }

    /// Where in its body the value is, that began at `since`.
    fn live(&self, b: &Indexed, v: &Value, since: (usize, usize)) -> Live {
        // (what a coroutine keeps is there when it is run again)
        let kept = v.local == 1 && self.tcx.is_coroutine(self.did(&v.inst));
        let next = |block: usize| {
            let t = &b.body.blocks[block].terminator;
            match t.kind {
                TerminatorKind::Return if kept => vec![0],
                _ => t.successors(),
            }
        };
        let ends: Vec<(usize, usize)> = b
            .ends
            .get(&v.local)
            .into_iter()
            .flatten()
            .filter(|(_, _, p)| v.path.starts_with(p))
            .map(|(b, i, _)| (*b, *i))
            .collect();
        let goes_on =
            |block: usize, from: usize| !ends.iter().any(|(b, e)| *b == block && *e >= from);
        let mut start = vec![false; b.body.blocks.len()];
        let mut work = Vec::new();
        if since.1 == END || goes_on(since.0, since.1) {
            work = next(since.0);
        }
        while let Some(x) = work.pop() {
            if !std::mem::replace(&mut start[x], true) && goes_on(x, 0) {
                work.extend(next(x));
            }
        }
        Live { start, since, ends }
    }

    fn did(&self, inst: &Instance) -> DefId {
        rustc_internal::internal(self.tcx, inst.def.def_id())
    }

    /// The way into a function from `at` (its block and, for a closure built, statement).
    fn enter(
        &mut self,
        inst: Instance,
        at: (usize, Option<usize>),
        by_std: bool,
        from: Option<usize>,
    ) -> Option<usize> {
        // the same call further out: the function calls itself, and what it returns goes back
        // to both
        let mut outer = from;
        while let Some(o) = outer {
            let e = &self.entered[o];
            if (e.inst, e.block, e.stmt, e.by_std) == (inst, at.0, at.1, by_std) {
                if from != Some(o)
                    && let Some(from) = from
                    && self.again.entry(o).or_default().insert(from)
                {
                    for v in self.left.get(&o).cloned().unwrap_or_default() {
                        self.leave(&v, o, Some(from));
                    }
                }
                return Some(o);
            }
            outer = e.from;
        }
        let depth = from.map_or(0, |f| self.entered[f].depth + 1);
        if depth >= MAX_CALLS {
            self.open.insert("it goes through too many calls".into());
            return None;
        }
        let e = Entered {
            inst,
            block: at.0,
            stmt: at.1,
            by_std,
            from,
            depth,
        };
        if let Some(i) = self.entered_at.get(&e) {
            return Some(*i);
        }
        self.entered.push(e.clone());
        self.entered_at.insert(e, self.entered.len() - 1);
        Some(self.entered.len() - 1)
    }

    /// A value leaves a function by the way `e` it came in, to where that call was made from.
    fn leave(&mut self, v: &Value, e: usize, from: Option<usize>) {
        let at = self.entered[e].clone();
        let Some(b) = self.body(at.inst) else { return };
        if !at.by_std {
            self.back(v, at.inst, &b.body, at.block, at.stmt, from);
        } else if v.since.is_some()
            && v.local == rustc_public::mir::RETURN_LOCAL
            && at.stmt.is_none()
            && let TerminatorKind::Call {
                func,
                args,
                destination,
                ..
            } = &b.body.blocks[at.block].terminator.kind
            && let Some(own) = self.body(v.inst)
        {
            // all that a call of the standard library can write may have it already (`outputs`);
            // what the function it runs gives, it certainly gives back, where that is what it is
            // for: `x.into()`, `x.map(f)`
            let locals = b.body.locals();
            let named = match func.ty(locals).ok().map(|t| t.kind_of()) {
                Some(TyKind::RigidTy(RigidTy::FnDef(d, _))) => {
                    path_of(self.tcx, rustc_internal::internal(self.tcx, d.def_id()))
                }
                _ => return,
            };
            let runs = |a: &Operand| a.ty(locals).ok().and_then(|t| self.runs(t)) == Some(v.inst);
            let handed = args.iter().filter(|a| runs(a)).count() == 1 && !named.ends_with("_key");
            let Ok(to) = destination.ty(locals) else {
                return;
            };
            let to = rustc_internal::internal(self.tcx, to);
            let gives = self.ty_of(&own.body, rustc_public::mir::RETURN_LOCAL);
            if (handed || origins::of_results("passes", &named))
                && within(to, gives)
                && let Some((path, true)) = self.kept(&v.path, gives, to, &Ran::Nothing)
            {
                let (l, p) = self.place(&b.body, destination);
                let since = Some((at.block, END));
                self.put(at.inst, l, joined(&p, &path), false, from, since);
            }
        }
    }

    fn put(
        &mut self,
        inst: Instance,
        local: Local,
        path: Path,
        written: bool,
        from: Option<usize>,
        since: Since,
    ) {
        let mut since = since.filter(|_| whole(&path));
        let mut v = Value {
            inst,
            local,
            path,
            written,
            from,
            since: None,
        };
        // (one that is certain goes everywhere one that is not does)
        if self.seen.len() >= 4 * MAX_VALUES {
            since = None;
        }
        let known = self.known.get(&v).copied();
        if known == Some(true) && since.is_none() {
            return;
        }
        if known.is_none() && self.known.len() >= MAX_VALUES {
            self.open.insert("too many values hold it".into());
            return;
        }
        // (but to the call that writes it: `terminator`)
        let all = since.is_some_and(|s| !(written && s.1 == END));
        self.known.insert(v.clone(), all || known == Some(true));
        v.since = since;
        if self.seen.insert(v.clone()) {
            self.work[usize::from(v.since.is_none())].push_back(v);
        }
    }

    fn used(&mut self, inst: Instance, kind: UseKind, span: rustc_span::Span, sure: bool) {
        if self.uses.len() >= MAX_USES {
            self.open.insert("too many uses".into());
            return;
        }
        let u = self.use_of(inst, kind, span, sure);
        self.uses.insert(u);
    }

    fn use_of(
        &self,
        inst: Instance,
        kind: UseKind,
        span: rustc_span::Span,
        sure: bool,
    ) -> ResultUse {
        let (at, text, mark) = crate::names::place(self.tcx, span);
        ResultUse {
            kind,
            at,
            text,
            mark,
            function: instance_name(self.tcx, &inst),
            sure,
        }
    }

    fn follow(&mut self) {
        while let Some(v) = {
            let [certain, others] = &mut self.work;
            certain.pop_front().or_else(|| others.pop_front())
        } {
            if self.open.len() > 16 {
                return;
            }
            let Some(b) = self.body(v.inst) else {
                self.open
                    .insert("a function that takes it has no body to read".into());
                continue;
            };
            let live = v.since.map(|s| self.live(&b, &v, s));
            let there = |block: usize, i: usize| live.as_ref().is_some_and(|l| l.at(block, i));
            for (block, stmt) in b.at.get(&v.local).cloned().unwrap_or_default() {
                match stmt {
                    Some(i) => self.statement(&v, &b.body, block, i, there(block, i)),
                    None => self.terminator(&v, &b.body, block, there(block, END)),
                }
            }
            // (a parameter written through: what the caller handed)
            if v.written
                && let Some(p) = (v.local > 0).then(|| b.body.arg_locals().get(v.local - 1))
                && let Some(p) = p
                && (self.refers(p.ty) || self.tcx.is_closure_like(self.did(&v.inst)))
            {
                let returns = |b: &rustc_public::mir::BasicBlock| {
                    matches!(b.terminator.kind, TerminatorKind::Return)
                };
                let mut ends = b.body.blocks.iter().enumerate().filter(|(_, b)| returns(b));
                let since = v.since.filter(|_| ends.any(|(i, _)| there(i, END)));
                self.callers_of(&Value { since, ..v });
            }
        }
    }

    /// `sure`: is the value there when the statement runs?
    fn statement(&mut self, v: &Value, body: &Body, block: usize, i: usize, sure: bool) {
        let since = sure.then_some((block, i + 1));
        let s = &body.blocks[block].statements[i];
        let StatementKind::Assign(dst, rv) = &s.kind else {
            return;
        };
        let (to, at) = self.place(body, dst);
        // through a reference, or into a field of what one points to
        let through = v.written
            || dst
                .projection
                .iter()
                .any(|e| matches!(e, ProjectionElem::Deref));
        // (`table[i] = x` with the value as the index: the table depends on it)
        if indices(dst).any(|l| l == v.local) && v.path.is_empty() {
            self.put(v.inst, to, at.clone(), through, v.from, None);
        }
        let span = s.source_info.span;
        let from = |s: &Self, p: &MirPlace| {
            if indices(p).any(|l| l == v.local) {
                return Some(Vec::new());
            }
            if p.local != v.local {
                return None;
            }
            part(&v.path, &s.place(body, p).1)
        };
        let of = |s: &Self, o: &Operand| match o {
            Operand::Copy(p) | Operand::Move(p) => from(s, p),
            _ => None,
        };
        // (`table[i]` with the value as the index is not the value)
        let read = |p: &MirPlace| since.filter(|_| !indices(p).any(|l| l == v.local));
        let given = |o: &Operand| match o {
            Operand::Copy(p) | Operand::Move(p) => read(p),
            _ => None,
        };
        match rv {
            Rvalue::Use(o, _) | Rvalue::Cast(_, o, _) | Rvalue::Repeat(o, _) => {
                if let Some(rest) = of(self, o) {
                    // (another type's fields are not its own)
                    let (rest, same) = match rv {
                        Rvalue::Cast(_, o, t) => {
                            let Some(rest) = self.cast(body, o, *t, rest) else {
                                return;
                            };
                            rest
                        }
                        _ => (rest, true),
                    };
                    let since = given(o).filter(|_| same);
                    self.put(v.inst, to, joined(&at, &rest), through, v.from, since);
                }
            }
            Rvalue::Ref(_, _, p)
            | Rvalue::AddressOf(_, p)
            | Rvalue::Reborrow(_, _, p)
            | Rvalue::CopyForDeref(p) => {
                if let Some(rest) = from(self, p) {
                    self.put(v.inst, to, joined(&at, &rest), through, v.from, read(p));
                }
            }
            Rvalue::Aggregate(kind, ops) => {
                for (k, o) in ops.iter().enumerate() {
                    let Some(rest) = of(self, o) else { continue };
                    let field = self.field(kind, k);
                    let path = joined(&joined(&at, &field), &rest);
                    // (a length beside a pointer is not what it points to)
                    let since =
                        given(o).filter(|_| k == 0 || !matches!(kind, AggregateKind::RawPtr(..)));
                    self.put(v.inst, to, path, through, v.from, since);
                    if let Some(c) = self.built(kind) {
                        let from = self.enter(v.inst, (block, Some(i)), false, v.from);
                        let since = since.and(from).map(|_| START);
                        self.put(c, 1, joined(&[k], &rest), false, from, since);
                    }
                }
            }
            Rvalue::BinaryOp(op, a, b) | Rvalue::CheckedBinaryOp(op, a, b) => {
                if of(self, a).or_else(|| of(self, b)).is_none() {
                    // (the place assigned to is all that names the local)
                } else if matches!(
                    op,
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge
                ) || matches!(op, BinOp::Cmp)
                {
                    // (`table[i]`: that the index is in the table)
                    if !self.asserted(v.inst, dst) {
                        let span = rustc_internal::internal(self.tcx, span);
                        self.used(v.inst, UseKind::Compared, span, sure);
                    }
                } else {
                    // (how far a pointer is moved is not what it points to)
                    let since = since.filter(|_| {
                        given(a).or(given(b)).is_some()
                            && !(matches!(op, BinOp::Offset) && of(self, a).is_none())
                    });
                    self.put(v.inst, to, at.clone(), through, v.from, since);
                }
            }
            Rvalue::UnaryOp(op, a) => {
                if !matches!(op, UnOp::PtrMetadata) && of(self, a).is_some() {
                    self.put(v.inst, to, at.clone(), through, v.from, given(a));
                }
            }
            // (how long it is, whether there is one)
            Rvalue::Len(_) | Rvalue::Discriminant(_) | Rvalue::ThreadLocalRef(_) => {}
        }
        // written through a reference made here: what it refers to (and since it was written)
        if v.written && to == v.local {
            let Some(rest) = part(&v.path, &at) else {
                return;
            };
            match rv {
                Rvalue::Ref(_, _, p)
                | Rvalue::AddressOf(_, p)
                | Rvalue::Reborrow(_, _, p)
                | Rvalue::CopyForDeref(p) => {
                    let (l, q) = self.place(body, p);
                    self.put(v.inst, l, joined(&q, &rest), true, v.from, v.since);
                }
                Rvalue::Cast(_, o, _) => match self.read(body, o) {
                    Some((l, q)) if self.points(body, o) => {
                        // (`&mut [u8; 32]` as `&mut [u8]`)
                        let held = o.ty(body.locals()).ok();
                        let held = held.map(|t| rustc_internal::internal(self.tcx, t));
                        let plain =
                            rest.is_empty() && held.is_some_and(|t| self.contents(t).is_empty());
                        let since = v.since.filter(|_| plain);
                        self.put(v.inst, l, q, true, v.from, since);
                    }
                    // (the pointer a `Box` is made of, which `vec![..]` writes through: what
                    // the box owns has it)
                    Some((l, q)) if self.points_at(body, dst) => {
                        self.put(v.inst, l, q, true, v.from, None);
                    }
                    Some(_) => {}
                    None => self.kept_static(o),
                },
                Rvalue::Use(o, _) => match self.read(body, o) {
                    Some((l, q)) if self.points(body, o) => {
                        self.put(v.inst, l, joined(&q, &rest), true, v.from, v.since);
                    }
                    Some(_) => {}
                    None => self.kept_static(o),
                },
                // (a pointer moved along: what it pointed into)
                Rvalue::BinaryOp(_, a, b) if self.points_at(body, dst) => {
                    for o in [a, b] {
                        if let Some((l, q)) = self.read(body, o).filter(|_| self.points(body, o)) {
                            self.put(v.inst, l, q, true, v.from, None);
                        }
                    }
                }
                Rvalue::Aggregate(kind, ops) => {
                    for (k, o) in ops.iter().enumerate() {
                        let rest = part(&rest, &self.field(kind, k));
                        if let (Some(rest), Some((l, q)), true) =
                            (rest, self.read(body, o), self.points(body, o))
                        {
                            self.put(v.inst, l, joined(&q, &rest), true, v.from, v.since);
                        }
                    }
                }
                Rvalue::ThreadLocalRef(_) => {
                    self.open.insert("it is kept in a static".into());
                }
                _ => {}
            }
        }
    }

    /// Is the truth value of a place only asserted, by a check the compiler adds?
    fn asserted(&mut self, inst: Instance, p: &MirPlace) -> bool {
        let Some(b) = self.body(inst) else {
            return false;
        };
        let mut any = false;
        p.projection.is_empty()
            && b.at.get(&p.local).into_iter().flatten().all(|(block, stmt)| {
                let block = &b.body.blocks[*block];
                match stmt {
                    Some(i) => {
                        matches!(&block.statements[*i].kind, StatementKind::Assign(d, _) if d == p)
                    }
                    None => {
                        any = true;
                        matches!(block.terminator.kind, TerminatorKind::Assert { .. })
                    }
                }
            })
            && any
    }

    /// What a cast keeps of the fields that hold the value; none where all it had was what a
    /// closure captured. A value of the program's made a trait object is run by who has the
    /// object, which is not followed; a closure's own code is.
    fn cast(&mut self, body: &Body, o: &Operand, t: PublicTy, rest: Path) -> Option<(Path, bool)> {
        let of = rustc_internal::internal(self.tcx, o.ty(body.locals()).ok()?);
        let to = rustc_internal::internal(self.tcx, t);
        let object = |t: &ty::Ty<'tcx>| matches!(t.kind(), ty::Dynamic(..));
        let (a, d) = (self.contents(of), self.contents(to));
        // (one that is only lent, for functions that are a use by themselves)
        let lent = to.is_ref()
            && matches!(to.peel_refs().kind(), ty::Dynamic(p, _) if p.principal_def_id()
                .is_some_and(|d| origins::of_results("objects", &path_of(self.tcx, d))));
        if lent {
            return Some((Vec::new(), rest.is_empty()));
        }
        if d.iter().any(object) && !a.iter().any(object) {
            let code = |t: &ty::Ty<'tcx>| t.is_closure() || t.is_coroutine();
            if !a.is_empty() && a.iter().all(code) {
                let runs = a.iter().any(|t| !self.on_drop(*t).is_empty());
                if runs {
                    self.open
                        .insert("it is in a trait object, whose drop is not followed".into());
                }
                return match rest.first() {
                    None | Some(&RESULT) => Some((rest, false)),
                    _ => None,
                };
            }
            self.open.insert("it is made a trait object".into());
        }
        if a == d {
            return Some((rest, true));
        }
        Some(self.kept(&rest, of, to, &Ran::Nothing).unwrap_or_default())
    }

    /// A constant written through: a static's address.
    fn kept_static(&mut self, o: &Operand) {
        if let Operand::Constant(c) = o
            && c.const_.ty().kind_of().is_any_ptr()
        {
            self.open.insert("it is kept in a static".into());
        }
    }

    fn terminator(&mut self, v: &Value, body: &Body, block: usize, sure: bool) {
        let t = &body.blocks[block].terminator;
        match &t.kind {
            TerminatorKind::Return if v.local == rustc_public::mir::RETURN_LOCAL => {
                let since = v.since.filter(|_| sure);
                self.callers_of(&Value { since, ..v.clone() });
            }
            TerminatorKind::SwitchInt { discr, .. } => {
                if self
                    .read(body, discr)
                    .is_some_and(|(l, used)| l == v.local && part(&v.path, &used).is_some())
                {
                    let span = rustc_internal::internal(self.tcx, t.source_info.span);
                    self.used(v.inst, UseKind::Branched, span, sure);
                }
            }
            TerminatorKind::Drop { place: p, .. } => {
                let (l, used) = self.place(body, p);
                if l == v.local
                    && let Some(rest) = part(&v.path, &used)
                    && let Ok(t) = p.ty(body.locals())
                {
                    let t = rustc_internal::internal(self.tcx, t);
                    self.dropped(v, block, t, &rest);
                }
            }
            TerminatorKind::InlineAsm { .. } => {
                self.open.insert("inline assembly reads it".into());
            }
            TerminatorKind::Call {
                func,
                args,
                destination,
                ..
            } => {
                // a pointer chosen by it, called
                if self.read(body, func).is_some_and(|(l, _)| l == v.local) {
                    let (l, p) = self.place(body, destination);
                    self.put(v.inst, l, p, false, v.from, None);
                }
                // (what the call itself wrote there it was not given)
                let own = v.written && !sure && v.since == Some((block, END));
                for (i, a) in args.iter().enumerate() {
                    if let Some((l, used)) = self.read(body, a)
                        && l == v.local
                        && !own
                        && let Some(rest) = part(&v.path, &used)
                    {
                        self.handed(v, body, block, i, rest, sure);
                    }
                }
                // the reference the call returned, written through: what it was made from
                if v.written && destination.local == v.local && self.points_at(body, destination) {
                    if self.shared_twice(destination, body) {
                        self.open
                            .insert("it is put where another value made with it reads".into());
                    }
                    let (_, used) = self.place(body, destination);
                    let rest = part(&v.path, &used);
                    let to = destination.ty(body.locals()).ok();
                    let to = to.map(|t| rustc_internal::internal(self.tcx, t));
                    let (Some(rest), Some(to)) = (rest, to) else {
                        return;
                    };
                    let alone = args.iter().filter(|a| self.points(body, a)).count() == 1;
                    for a in args {
                        match self.read(body, a) {
                            Some((l, q)) if self.points(body, a) => {
                                // (the fields are those of what the argument holds, where it
                                // holds all the result does)
                                let Ok(held) = a.ty(body.locals()) else {
                                    continue;
                                };
                                let held = rustc_internal::internal(self.tcx, held);
                                let (rest, made, _, found) = self.unsided(&rest, to);
                                let Some((side, held)) = self.sided(made, held, &[], &Ran::Nothing)
                                else {
                                    continue;
                                };
                                let made = self.contents(made);
                                let same = !made.is_empty()
                                    && held.is_some_and(|h| {
                                        let h = self.contents(h);
                                        made.iter().all(|t| h.contains(t))
                                    });
                                // (one with no fields, of one with none: bytes, or an
                                // algorithm's array of them)
                                let bytes =
                                    |ts: &[ty::Ty<'tcx>]| ts.iter().all(|t| self.algorithm(*t));
                                let plain = rest.is_empty()
                                    && bytes(&made)
                                    && held.is_some_and(|h| bytes(&self.contents(h)));
                                let since = v.since.filter(|_| alone && found && (same || plain));
                                let rest = if same { rest } else { Path::new() };
                                let rest = joined(&side, &rest);
                                self.put(v.inst, l, joined(&q, &rest), true, v.from, since);
                            }
                            Some(_) => {}
                            None => self.kept_static(a),
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// The closure or coroutine an aggregate builds.
    fn built(&self, kind: &AggregateKind) -> Option<Instance> {
        let (def, args) = match kind {
            AggregateKind::Closure(def, args) => (def.def_id(), args),
            AggregateKind::Coroutine(def, args) => (def.def_id(), args),
            AggregateKind::CoroutineClosure(def, args) => (def.def_id(), args),
            _ => return None,
        };
        let did = rustc_internal::internal(self.tcx, def);
        let args = rustc_internal::internal(self.tcx, args);
        Some(rustc_internal::stable(ty::Instance::new_raw(did, args)))
    }

    /// The functions among a call's arguments, which the callee may run: closures, and function
    /// items.
    fn runs(&self, t: PublicTy) -> Option<Instance> {
        let tcx = self.tcx;
        let env = ty::TypingEnv::fully_monomorphized();
        match rustc_internal::internal(tcx, t).peel_refs().kind() {
            ty::Closure(d, args) => Some(rustc_internal::stable(ty::Instance::new_raw(*d, args))),
            ty::FnDef(d, args) => ty::Instance::try_resolve(tcx, env, *d, args.skip_binder())
                .ok()
                .flatten()
                .map(rustc_internal::stable),
            _ => None,
        }
    }

    /// The value as argument `i` of the call `t` ends in.
    fn handed(&mut self, v: &Value, body: &Body, block: usize, i: usize, rest: Path, sure: bool) {
        let since = sure.then_some((block, END));
        let (inst, t) = (v.inst, &body.blocks[block].terminator);
        let TerminatorKind::Call {
            func,
            args,
            destination,
            ..
        } = &t.kind
        else {
            return;
        };
        let tcx = self.tcx;
        let Some((def, gargs)) =
            func.ty(body.locals())
                .ok()
                .and_then(|t| match t.kind_of().rigid() {
                    Some(RigidTy::FnDef(d, a)) => Some((*d, a.clone())),
                    _ => None,
                })
        else {
            self.open
                .insert("it is handed to a function called through a pointer".into());
            return;
        };
        let named = rustc_internal::internal(tcx, def.def_id());
        let callee = Instance::resolve(def, &gargs).ok();
        let did = callee.as_ref().map_or(named, |c| self.did(c));
        if self.clears(did) {
            return;
        }
        // the call of a closure: its arguments are a tuple's fields
        if let Some(c) = callee
            && tcx.is_closure_like(did)
            && !matches!(c.kind, InstanceKind::Virtual { .. })
        {
            // (what it returns, or writes into what it is given, is all the call's)
            if i == 0 && rest.len() > 1 && rest[0] == RESULT {
                let (l, p) = self.place(body, destination);
                self.put(inst, l, joined(&p, &rest[1..]), false, v.from, since);
                return;
            }
            if i == 0 && rest.first().is_none_or(|f| *f == RESULT) {
                self.outputs(v, body, block, 0, &Vec::new(), sure && !rest.is_empty());
                if !rest.is_empty() {
                    return;
                }
            }
            let from = self.enter(inst, (block, None), false, v.from);
            let start = since.and(from).map(|_| START);
            match (i, rest.split_first()) {
                (0, _) => self.put(c, 1, rest, false, from, start),
                (_, _) if tcx.is_coroutine(did) => self.put(c, 1 + i, rest, false, from, start),
                (_, Some((k, more))) if *k < KEY => {
                    self.put(c, 2 + k, more.to_vec(), false, from, start);
                }
                _ => {
                    for k in 1..self.body(c).map_or(1, |b| b.body.arg_locals().len()) {
                        self.put(c, 1 + k, Vec::new(), false, from, None);
                    }
                }
            }
            return;
        }
        let span = match func {
            Operand::Constant(c) => crate::names::named_span(
                tcx,
                crate::names::written(
                    rustc_internal::internal(tcx, c.span),
                    rustc_internal::internal(tcx, t.source_info.span),
                ),
                named,
            ),
            _ => rustc_internal::internal(tcx, t.source_info.span),
        };
        let path = path_of(tcx, named);
        // (a trait of the crypto set's, `Aead`, implemented outside it: the CBOM has the call, and
        // the code that implements it is read)
        let operation = self.enters_crypto(inst, named.krate);
        let crypto = operation || self.enters_crypto(inst, did.krate);
        let kind = UseKind::Call {
            callee: path.clone(),
            crypto,
            arg: i,
        };
        let is_virtual = callee.is_some_and(|c| matches!(c.kind, InstanceKind::Virtual { .. }));
        let shim = callee.is_some_and(|c| matches!(c.kind, InstanceKind::Shim));
        let std = self.w.cx.std_crate(named.krate) && (shim || self.w.cx.std_crate(did.krate));
        if std || is_virtual && self.w.cx.std_crate(named.krate) {
            let ty_at = |j: usize| -> Option<ty::Ty<'tcx>> {
                let t = args.get(j)?.ty(body.locals()).ok()?;
                Some(rustc_internal::internal(tcx, t))
            };
            let is = |list: &str, t: ty::Ty<'tcx>| {
                t.peel_refs()
                    .ty_adt_def()
                    .is_some_and(|a| origins::of_results(list, &path_of(tcx, a.did())))
            };
            let made = destination
                .ty(body.locals())
                .ok()
                .map(|t| rustc_internal::internal(tcx, t));
            if origins::of_results("reads", &path) {
                if let Some(t) = ty_at(i)
                    && matches!(t.kind(), ty::Adt(..) | ty::Tuple(..) | ty::Closure(..))
                {
                    self.dropped(v, block, t, &rest);
                }
                return;
            }
            // what a map or a set finds an element by
            if i == 1
                && ty_at(0).is_some_and(|t| is("containers", t))
                && origins::of_results("keys", &path)
            {
                self.used(inst, UseKind::Key { of: path }, span, sure);
                if let Some((l, mut p)) = self.read(body, &args[0]) {
                    p.push(KEY);
                    self.put(inst, l, p, true, v.from, since);
                }
                return;
            }
            // (which is not what it finds)
            if i == 0
                && rest == [KEY]
                && ty_at(0).is_some_and(|t| is("keyed", t))
                && origins::of_results("finds", &path)
                && !(is("sets", ty_at(0).unwrap()) && !made.is_some_and(|t| self.answer(t)))
            {
                if let Some(t) = made
                    && self.contents(t).iter().any(|t| self.holder(*t))
                {
                    let (l, mut p) = self.place(body, destination);
                    p.push(KEY);
                    self.put(inst, l, p, false, v.from, None);
                }
                return;
            }
            let effect = origins::of_results("effects", &path);
            if effect {
                self.used(inst, kind.clone(), span, sure);
                // (a file, a socket: what is written there does not come back as the value)
                if origins::of_results("ends", &path) {
                    return;
                }
            } else if is_virtual && i > 0 {
                self.used(inst, kind, span, sure);
                self.open
                    .insert("it is handed to a method of a trait object".into());
                return;
            }
            // made the elements of a set
            if let Some(t) = made
                && !t.is_ref()
                && is("containers", t)
                && !ty_at(i).is_some_and(|a| self.contents(a).contains(&t))
            {
                if is("sets", t) {
                    self.used(inst, UseKind::Key { of: path }, span, sure);
                    let (l, mut p) = self.place(body, destination);
                    p.push(KEY);
                    self.put(inst, l, p, false, v.from, since);
                    return;
                }
                self.used(inst, kind.clone(), span, sure);
            }
            let into = self.outputs(v, body, block, i, &rest, sure);
            if made.is_some_and(|t| self.answer(t)) {
                self.used(inst, UseKind::Compared, span, sure);
            } else if !into && !effect {
                self.used(inst, kind, span, sure);
            }
            return;
        }
        // (what it is for is said of the function, whatever implements it: a trait object's too)
        if origins::of_results("named", &crate::scan::strip_generics(&path)) {
            self.used(inst, kind, span, sure);
            return;
        }
        if is_virtual {
            self.used(inst, kind, span, sure);
            self.open
                .insert("it is handed to a method of a trait object".into());
            return;
        }
        // (bytes as text: what the types' own functions say is all it runs)
        if origins::of_results("encodes", &path)
            && args.get(i).is_some_and(|a| {
                let t = a.ty(body.locals()).unwrap();
                let all = self.contents(rustc_internal::internal(tcx, t));
                all.into_iter().all(|t| self.algorithm(t))
            })
        {
            self.outputs(v, body, block, i, &rest, sure);
            return;
        }
        // (a dependency of an algorithm's crate, generic-array, is code like any other where
        // the program calls it)
        let entered = !self.w.cx.stop_crate(did.krate);
        if (self.enters_crypto(inst, did.krate) || !entered)
            && self.mixes(v, body, block, &kind, span, sure)
        {
            return;
        }
        if crypto || !entered {
            self.used(inst, kind.clone(), span, sure);
        }
        if !entered {
            self.outputs(v, body, block, i, &Vec::new(), sure);
            return;
        }
        match callee {
            Some(c)
                if matches!(
                    c.kind,
                    InstanceKind::Intrinsic | InstanceKind::LlvmIntrinsic
                ) =>
            {
                self.outputs(v, body, block, i, &Vec::new(), sure);
            }
            Some(c) if self.body(c).is_some() => {
                let from = self.enter(inst, (block, None), false, v.from);
                let start = since.and(from).map(|_| START);
                self.put(c, 1 + i, rest, false, from, start);
            }
            _ => {
                self.used(inst, kind, span, sure);
                self.open.insert(format!("{path} has no body to read"));
            }
        }
    }

    /// All a call that is not entered can write what it is given into: its result, what its
    /// other arguments refer to, and the functions among them, which it may run on it. Is there
    /// any?
    /// `rest`: the fields of what it is given that hold the value; `sure`: whether they do.
    ///
    /// What it writes may be anything of what it is given. It certainly is the value where it
    /// can write one thing alone, or gives back what its own value (the first argument) or the
    /// function handed to it makes, and the types say that it is the content (`carries`).
    fn outputs(
        &mut self,
        v: &Value,
        body: &Body,
        block: usize,
        from: usize,
        rest: &Path,
        sure: bool,
    ) -> bool {
        let inst = v.inst;
        let TerminatorKind::Call {
            func,
            args,
            destination,
            ..
        } = &body.blocks[block].terminator.kind
        else {
            return false;
        };
        let tcx = self.tcx;
        let callee = func
            .ty(body.locals())
            .ok()
            .and_then(|t| match t.kind_of().rigid() {
                Some(RigidTy::FnDef(d, a)) => Instance::resolve(*d, a).ok(),
                _ => None,
            });
        let named = func
            .ty(body.locals())
            .ok()
            .and_then(|t| match t.kind_of().rigid() {
                Some(RigidTy::FnDef(d, a)) => Some((
                    rustc_internal::internal(tcx, d.def_id()),
                    rustc_internal::internal(tcx, a),
                )),
                _ => None,
            });
        let path = named.map_or_else(String::new, |(d, _)| path_of(tcx, d));
        let called_did = callee.as_ref().map(|c| self.did(c));
        let called = callee.and_then(|c| self.run_by(c));
        let types: Vec<Option<ty::Ty<'tcx>>> = args
            .iter()
            .map(|a| {
                let t = a.ty(body.locals()).ok()?;
                Some(rustc_internal::internal(tcx, t))
            })
            .collect();
        // (a draw has no argument that holds the value yet)
        let of = types.get(from).copied().flatten();
        let stop = called_did.is_some_and(|d| self.w.cx.stop_crate(d.krate))
            || origins::of_results("encodes", &path);
        let carried = origins::of_results("carries", &path);
        // `x.into()` is the function it runs
        let passes = origins::of_results("passes", &path);
        // (an encryption gives back what hides it)
        let sure = sure && !(stop && origins::of_results("hides", &path));
        // (`max_by_key(f)` gives back what `f` was given)
        let returned = rest.first() == Some(&RESULT) && !path.ends_with("_key");
        let carries = |s: &Self, to: ty::Ty<'tcx>| {
            stop || returned || of.is_none_or(|of| s.carries(&path, of, to))
        };
        let keep = |s: &Self, to: ty::Ty<'tcx>, ran: &Ran<'tcx>| {
            let (mut path, mut to) = (Path::new(), to);
            // (an algorithm's error says how it failed: neither what it gives nor what it was
            // given is there)
            while let Some(sides) = s.fallible(to).filter(|_| of.is_none() || stop) {
                path.push(SIDE);
                to = sides[0];
            }
            if !path.is_empty() && s.blank(to) {
                return None;
            }
            match of {
                Some(of) => {
                    let (rest, exact) = s.kept(rest, of, to, ran)?;
                    let shown = rest.is_empty() && carried && s.contents(to).is_empty();
                    Some((joined(&path, &rest), exact || stop || shown))
                }
                None => Some((path, true)),
            }
        };
        // (a closure or a future called: its code says what it writes into itself)
        let called_code = of.is_some_and(|t| {
            let code = |t: ty::Ty<'tcx>| t.is_closure() || t.is_coroutine();
            let all = self.contents(t);
            !all.is_empty() && all.into_iter().all(code)
        });
        // the code of the program's it runs on it
        // (what a closure captured is read by its own code, wherever the closure goes)
        let mut any = called_code && rest.first().is_some_and(|k| *k < SIDE);
        let mut ran = Ran::Nothing;
        let mut methods = Vec::new();
        for (j, a) in args.iter().enumerate() {
            let Some(t) = types[j] else { continue };
            if j != from
                && let Some(f) = self.runs(a.ty(body.locals()).unwrap())
            {
                let did = self.did(&f);
                if self.w.cx.std_crate(did.krate) {
                    continue;
                }
                any = true;
                let entered = !self.w.cx.stop_crate(did.krate);
                // (a closure is code of who wrote it, whoever runs it)
                if self.enters_crypto(inst, did.krate) && !tcx.is_closure_like(did) || !entered {
                    let kind = UseKind::Call {
                        callee: path_of(tcx, did),
                        crypto: true,
                        arg: 0,
                    };
                    let span = body.blocks[block].terminator.source_info.span;
                    self.used(inst, kind, rustc_internal::internal(tcx, span), false);
                }
                if !entered {
                    continue;
                }
                let first = if tcx.is_closure_like(did) { 2 } else { 1 };
                let Some(b) = self.body(f) else {
                    ran = Ran::Unknown;
                    continue;
                };
                let takes = first..=b.body.arg_locals().len();
                let gives = std::iter::once(rustc_public::mir::RETURN_LOCAL).chain(takes);
                let gives = gives.map(|l| self.ty_of(&b.body, l));
                match &mut ran {
                    Ran::Nothing => ran = Ran::Gives(gives.collect()),
                    Ran::Gives(g) => g.extend(gives),
                    Ran::Unknown => {}
                }
                let to = self.enter(inst, (block, None), true, v.from);
                let one = b.body.arg_locals().len() == first;
                for l in first..=b.body.arg_locals().len() {
                    let t = self.ty_of(&b.body, l);
                    if let Some((path, exact)) = keep(self, t, &Ran::Nothing) {
                        let sure = sure && one && from == 0 && exact && carries(self, t);
                        let since = to.filter(|_| sure).map(|_| START);
                        self.put(f, l, path, false, to, since);
                    }
                }
                continue;
            }
            for a in t.walk().filter_map(|a| a.as_type()) {
                if j != from && matches!(a.kind(), ty::FnPtr(..)) {
                    self.open
                        .insert("it is handed to a function called through a pointer".into());
                }
                let Some(def) = a.ty_adt_def() else { continue };
                // (its own value has it where the argument that has it is of the type)
                methods.push((def.did(), if j == from { 1 } else { 2 }));
            }
        }
        // (`x.into()`, `text.parse()`: the functions of the type made)
        let made = destination.ty(body.locals()).ok();
        let made = made.map(|t| rustc_internal::internal(tcx, t));
        for a in made
            .iter()
            .flat_map(|t| t.walk())
            .filter_map(|a| a.as_type())
        {
            if let Some(def) = a.ty_adt_def()
                && called.is_some()
            {
                methods.push((def.did(), 1));
            }
        }
        let mut entered = HashSet::new();
        for (def, first) in methods {
            for f in self.by_std.get(&def).cloned().unwrap_or_default() {
                if called.as_ref().is_some_and(|c| !c.contains(&f))
                    || self.copies(f)
                    || !entered.insert((f, first))
                {
                    continue;
                }
                ran = Ran::Unknown;
                let Some(b) = self.body(f) else { continue };
                let to = self.enter(inst, (block, None), true, v.from);
                for l in first..=b.body.arg_locals().len() {
                    let t = self.ty_of(&b.body, l);
                    // (what a `Display` writes to is not given it)
                    let formats = t
                        .peel_refs()
                        .ty_adt_def()
                        .is_some_and(|a| path_of(tcx, a.did()) == "core::fmt::Formatter");
                    if l > 1 && formats {
                        continue;
                    }
                    if let Some((path, exact)) = keep(self, t, &Ran::Nothing) {
                        let sure = sure && passes && exact;
                        let since = to.filter(|_| sure).map(|_| START);
                        self.put(f, l, path, false, to, since);
                    }
                }
            }
        }
        let mut gives = None;
        let holder = of.map(|of| self.holding(rest, of));
        let has = |t: ty::Ty<'tcx>| holder.is_some_and(|h| h != t && within(t, h));
        if named.is_some_and(|(d, _)| self.drops_side(d, from, rest)) {
            any = true;
        } else if let Ok(t) = destination.ty(body.locals()) {
            let t = rustc_internal::internal(tcx, t);
            // (what is drawn may be a truth value)
            let rest = keep(self, t, &ran);
            if let Some((rest, exact)) = rest
                && !(self.empty(t) && !has(t) || from != usize::MAX && self.answer(t))
            {
                any = true;
                let object = |t: &ty::Ty<'tcx>| matches!(t.kind(), ty::Dynamic(..));
                if of.is_some_and(|of| {
                    let a = self.contents(of);
                    !a.is_empty() && !a.iter().any(object)
                }) && self.contents(t).iter().any(object)
                {
                    self.open.insert("it is made a trait object".into());
                }
                let (l, p) = self.place(body, destination);
                let own = from == usize::MAX || from == 0 || stop || returned;
                let sure = sure && exact && carries(self, t) && (own || carried);
                let since = sure.then_some((block, END));
                self.put(inst, l, joined(&p, &rest), false, v.from, since);
                gives = Some(t);
            }
        }
        let mut written = Vec::new();
        for (j, a) in args.iter().enumerate() {
            let Some(t) = types[j] else { continue };
            // what a generator is given by a draw is not what the draw gave; nothing is put
            // into what a future is polled with; what a closure returns is not the closure's
            if t.peel_refs().ty_adt_def().is_some_and(|a| {
                origins::generator(tcx.item_name(a.did()).as_str())
                    || origins::of_results("apart", &path_of(tcx, a.did()))
            }) || j == from && rest.first() == Some(&RESULT)
                || j == from && called_code
            {
                continue;
            }
            let refers = self.refers(a.ty(body.locals()).unwrap())
                && named.is_none_or(|(d, args)| self.writes(d, args, j));
            if j != from
                && refers
                && t.walk()
                    .filter_map(|a| a.as_type())
                    .any(|t| matches!(t.kind(), ty::Dynamic(..)))
            {
                self.open.insert("it is given to a trait object".into());
            }
            // (a file or a socket it was written to does not give it back)
            let ends = t
                .peel_refs()
                .ty_adt_def()
                .is_some_and(|a| origins::of_results("effects", &path_of(tcx, a.did())));
            if refers && !ends {
                any = true;
                match self.read(body, a) {
                    Some((l, p)) => {
                        if let Some((rest, exact)) = keep(self, t, &ran) {
                            let exact = exact && carries(self, t);
                            written.push((j, l, joined(&p, &rest), exact, t));
                        }
                    }
                    None => self.kept_static(a),
                }
            }
        }
        let alone = written.iter().filter(|w| w.0 != from).count() == 1;
        for (j, l, path, exact, t) in written {
            // (`hasher.chain(x)` gives back the hasher it writes)
            let other = gives.is_some_and(|g| !g.is_ref() || g.peel_refs() != t.peel_refs());
            let sure =
                sure && exact && j != from && alone && (!other || stop && from != usize::MAX);
            self.put(inst, l, path, true, v.from, sure.then_some((block, END)));
        }
        any
    }

    /// Is the function a derived `clone`, which gives each field to the same one?
    fn copies(&self, f: Instance) -> bool {
        let did = self.did(&f);
        self.tcx.item_name(did).as_str() == "clone"
            && self
                .tcx
                .trait_impl_of_assoc(did)
                .is_some_and(|i| self.tcx.is_automatically_derived(i))
    }

    /// The functions outside the standard library that a function comes to in the walk, by
    /// itself or through others of the standard library; not known for one of the standard
    /// library that the walk does not have.
    fn run_by(&mut self, c: Instance) -> Option<Rc<HashSet<Instance>>> {
        if let Some(r) = self.runs_of.get(&c) {
            return r.clone();
        }
        let std = self.w.cx.std_crate(self.did(&c).krate);
        let r = (!std || self.std_calls.contains_key(&c)).then(|| {
            let (mut out, mut seen, mut work) = (HashSet::new(), HashSet::from([c]), vec![c]);
            while let Some(i) = work.pop() {
                for n in self.std_calls.get(&i).into_iter().flatten() {
                    let did = rustc_internal::internal(self.tcx, n.def.def_id());
                    if self.w.cx.std_crate(did.krate) || matches!(n.kind, InstanceKind::Shim) {
                        if seen.insert(*n) {
                            work.push(*n);
                        }
                    } else {
                        out.insert(*n);
                    }
                }
            }
            Rc::new(out)
        });
        self.runs_of.insert(c, r.clone());
        r
    }

    /// Has a value of the type no content, but for which variant it is (`Result<(), fmt::Error>`)?
    fn empty(&self, t: ty::Ty<'tcx>) -> bool {
        let tcx = self.tcx;
        let none = |t: ty::Ty<'tcx>| {
            tcx.layout_of(ty::TypingEnv::fully_monomorphized().as_query_input(t))
                .is_ok_and(|l| l.is_zst())
        };
        none(t)
            || match self.sides(t) {
                Some(sides) => sides.iter().all(|t| self.blank(*t)),
                None => {
                    matches!(t.kind(), ty::Adt(a, args) if a.is_enum()
                        && (self.w.cx.std_crate(a.did().krate) && args.types().next().is_some())
                        && a.all_fields().all(|f| self.blank(f.ty(tcx, args).skip_norm_wip())))
                }
            }
    }

    /// Is the type a truth value or an order: what it says of a value is not the value?
    fn answer(&self, t: ty::Ty<'tcx>) -> bool {
        let order = |t: ty::Ty<'tcx>| {
            t.ty_adt_def()
                .is_some_and(|a| path_of(self.tcx, a.did()) == "core::cmp::Ordering")
        };
        t.is_bool()
            || order(t)
            || matches!(t.kind(), ty::Adt(_, args) if args.types().next().is_some_and(order)
                && args.types().count() == 1)
    }

    /// Does a call make two values at once that share memory (a channel's two ends)? What is
    /// written through one is read through the other, which nothing here says.
    fn shared_twice(&self, p: &MirPlace, body: &Body) -> bool {
        fn shares<'tcx>(tcx: TyCtxt<'tcx>, t: ty::Ty<'tcx>, depth: usize) -> bool {
            match t.kind() {
                ty::RawPtr(..) => true,
                ty::Adt(a, args) if depth < 6 && !a.is_box() => a
                    .all_fields()
                    .any(|f| shares(tcx, f.ty(tcx, args).skip_norm_wip(), depth + 1)),
                ty::Tuple(ts) => ts.iter().any(|t| shares(tcx, t, depth + 1)),
                _ => false,
            }
        }
        let tcx = self.tcx;
        p.ty(body.locals())
            .map(|t| rustc_internal::internal(tcx, t))
            .is_ok_and(|t| match t.kind() {
                ty::Tuple(ts) => ts.iter().filter(|t| shares(tcx, *t, 0)).count() > 1,
                _ => false,
            })
    }

    /// Can what is written through a value of the type be read elsewhere: is there a `&mut` in
    /// it, a raw pointer, a trait object, or something shared that can be changed (a `&` to a
    /// cell or a lock, an `Arc` of one)?
    fn refers(&self, t: PublicTy) -> bool {
        self.refers_to(rustc_internal::internal(self.tcx, t))
    }

    fn refers_to(&self, t: ty::Ty<'tcx>) -> bool {
        if let Some(r) = self.referring.borrow().get(&t) {
            return *r;
        }
        let r = self.refers_in(t, false, &mut HashSet::new());
        self.referring.borrow_mut().insert(t, r);
        r
    }

    /// `of_std`: is it in a type of the standard library, whose own raw pointers point to what
    /// the value owns, or to what a lifetime beside them borrows (`PhantomData<&mut T>`)?
    fn refers_in(&self, t: ty::Ty<'tcx>, of_std: bool, seen: &mut HashSet<ty::Ty<'tcx>>) -> bool {
        let tcx = self.tcx;
        let changes = |t: ty::Ty<'tcx>| !t.is_freeze(tcx, ty::TypingEnv::fully_monomorphized());
        // (one looked at already adds nothing; a type that never ends is taken to refer)
        if !seen.insert(t) {
            return false;
        }
        if seen.len() > 5_000 {
            return true;
        }
        match t.kind() {
            ty::Ref(_, of, m) => m.is_mut() || changes(*of) || self.refers_in(*of, of_std, seen),
            ty::RawPtr(..) => !of_std,
            ty::Dynamic(..) | ty::Coroutine(..) | ty::CoroutineClosure(..) => true,
            ty::Array(of, _) | ty::Slice(of) => self.refers_in(*of, of_std, seen),
            ty::Tuple(ts) => ts.iter().any(|t| self.refers_in(t, of_std, seen)),
            ty::Closure(_, args) => args
                .as_closure()
                .upvar_tys()
                .iter()
                .any(|t| self.refers_in(t, false, seen)),
            ty::Adt(a, args) => {
                let std = self.w.cx.std_crate(a.did().krate);
                let shared = std
                    && matches!(
                        path_of(tcx, a.did()).as_str(),
                        "alloc::sync::Arc"
                            | "alloc::sync::Weak"
                            | "alloc::rc::Rc"
                            | "alloc::rc::Weak"
                    );
                shared && args.types().next().is_some_and(changes)
                    || args.types().any(|t| self.refers_in(t, false, seen))
                    || a.all_fields()
                        .any(|f| self.refers_in(f.ty(tcx, args).skip_norm_wip(), std, seen))
            }
            _ => false,
        }
    }

    /// Is the operand of a type that refers to something: written through, that has the value?
    fn points(&self, body: &Body, o: &Operand) -> bool {
        o.ty(body.locals()).is_ok_and(|t| self.refers(t))
    }

    fn points_at(&self, body: &Body, p: &MirPlace) -> bool {
        p.ty(body.locals()).is_ok_and(|t| self.refers(t))
    }

    /// The value goes back to where its function was entered from: `block` of `c`, by the call
    /// that ends it or the closure its statement `stmt` builds. Is that where it was?
    fn back(
        &mut self,
        v: &Value,
        c: Instance,
        b: &Body,
        block: usize,
        stmt: Option<usize>,
        from: Option<usize>,
    ) -> bool {
        let (tcx, inst) = (self.tcx, v.inst);
        let returned = v.local == rustc_public::mir::RETURN_LOCAL;
        let since = v.since.map(|_| (block, stmt.map_or(END, |i| i + 1)));
        let closure = tcx.is_closure_like(self.did(&inst));
        if let Some(i) = stmt {
            let StatementKind::Assign(dst, Rvalue::Aggregate(kind, ops)) =
                &b.blocks[block].statements[i].kind
            else {
                return false;
            };
            if self.built(kind) != Some(inst) {
                return false;
            }
            let (l, p) = self.place(b, dst);
            match v.path.split_first() {
                // (what it writes into what it is given is its caller's, as what it returns)
                _ if returned => {
                    let q = joined(&joined(&p, &[RESULT]), &v.path);
                    self.put(c, l, q, false, from, since);
                }
                _ if v.local != 1 => self.put(c, l, joined(&p, &[RESULT]), false, from, None),
                None => {
                    for o in ops {
                        if self.points(b, o)
                            && let Some((l, q)) = self.read(b, o)
                        {
                            self.put(c, l, q, true, from, None);
                        }
                    }
                }
                // (a variable a coroutine keeps between two `await`s is not one it captured)
                Some((k, rest)) => {
                    if let Some((l, q)) = ops.get(*k).and_then(|o| self.read(b, o)) {
                        self.put(c, l, joined(&q, rest), true, from, since);
                    }
                }
            }
            return true;
        }
        let TerminatorKind::Call {
            func,
            args,
            destination,
            ..
        } = &b.blocks[block].terminator.kind
        else {
            return false;
        };
        let locals = b.locals();
        let callee = func
            .ty(locals)
            .ok()
            .and_then(|t| match t.kind_of().rigid() {
                Some(RigidTy::FnDef(d, a)) => Instance::resolve(*d, a).ok(),
                _ => None,
            });
        let mut found = false;
        if callee == Some(inst) {
            found = true;
            if returned {
                let (l, p) = self.place(b, destination);
                self.put(c, l, joined(&p, &v.path), false, from, since);
            } else if closure && v.path.first().is_some_and(|k| (VARIANT..KEY).contains(k)) {
                // (its own variable)
            } else if closure && v.local > 1 && !tcx.is_coroutine(self.did(&inst)) {
                if let Some((l, q)) = args.get(1).and_then(|a| self.read(b, a)) {
                    let q = joined(&joined(&q, &[v.local - 2]), &v.path);
                    self.put(c, l, q, true, from, since);
                }
            } else if let Some(a) = args.get(v.local - 1) {
                match self.read(b, a) {
                    Some((l, q)) => self.put(c, l, joined(&q, &v.path), true, from, since),
                    None => self.kept_static(a),
                }
            }
        }
        // handed as a value to what runs it (`map(digest_of)`)
        for (j, a) in args.iter().enumerate() {
            if matches!(a, Operand::Constant(_))
                && a.ty(locals).ok().and_then(|t| self.runs(t)) == Some(inst)
            {
                found = true;
                let at = Value {
                    inst: c,
                    from,
                    ..v.clone()
                };
                self.outputs(&at, b, block, j, &Vec::new(), false);
            }
        }
        found
    }

    /// The value returned, or written through a parameter: at the calls of the function.
    fn callers_of(&mut self, v: &Value) {
        let tcx = self.tcx;
        let inst = v.inst;
        let did = self.did(&inst);
        let closure = tcx.is_closure_like(did);
        let captured = closure && v.local == 1;
        // (a variable a closure captured, and writes where it is called: it is in the function
        // that builds the closure, the nearest that led here)
        let mut outer = v.from;
        while let Some(o) = outer
            && captured
            && self.entered[v.from.unwrap()].stmt.is_none()
        {
            let at = self.entered[o].clone();
            outer = at.from;
            let Some(b) = self.body(at.inst) else {
                continue;
            };
            let mut found = false;
            for block in 0..b.body.blocks.len() {
                for i in 0..b.body.blocks[block].statements.len() {
                    found |= self.back(v, at.inst, &b.body, block, Some(i), at.from);
                }
            }
            if found {
                return;
            }
        }
        if let Some(e) = v.from
            && !(captured && self.entered[e].stmt.is_none())
        {
            self.left.entry(e).or_default().push(v.clone());
            self.leave(v, e, self.entered[e].from);
            for from in self.again.get(&e).cloned().unwrap_or_default() {
                self.leave(v, e, Some(from));
            }
            return;
        }
        // (a root of the walk has no first caller: `main`, or what a library gives its users)
        if tcx.codegen_fn_attrs(did).contains_extern_indicator() {
            self.open
                .insert("code that is not Rust's calls the function that makes it".into());
        } else if !self.w.parent.contains_key(&inst) {
            let span = tcx.def_span(did);
            self.used(inst, UseKind::Returned, span, v.since.is_some());
        }
        let (mut by_std, mut followed) = (false, false);
        for c in self.w.callers.get(&inst).cloned().unwrap_or_default() {
            let from = self.did(&c);
            if self.w.cx.std_crate(from.krate) || matches!(c.kind, InstanceKind::Shim) {
                by_std = true;
                continue;
            }
            let Some(b) = self.body(c) else {
                self.open
                    .insert("a function that calls for it has no body to read".into());
                continue;
            };
            let mut found = false;
            for block in 0..b.body.blocks.len() {
                if closure {
                    for i in 0..b.body.blocks[block].statements.len() {
                        found |= self.back(v, c, &b.body, block, Some(i), None);
                    }
                }
                found |= self.back(v, c, &b.body, block, None, None);
            }
            followed |= found;
            if !found {
                self.open.insert(if closure {
                    "a closure that makes it is not followed".into()
                } else {
                    "the function that makes it is called through a pointer or a trait object"
                        .into()
                });
            }
        }
        // (a closure the standard library runs is followed from where it was handed; for a
        // method of the program's it calls, an iterator's, that is not known)
        if by_std && !(closure && followed) {
            self.open
                .insert("the standard library calls the function that makes it".into());
        }
    }
}

/// The type a method's implementation, or a trait's own method, is of.
fn self_type<'tcx>(tcx: TyCtxt<'tcx>, f: Instance) -> Option<ty::Ty<'tcx>> {
    let did = rustc_internal::internal(tcx, f.def.def_id());
    let args = rustc_internal::internal(tcx, f).args;
    match tcx.assoc_parent(did) {
        Some((_, DefKind::Trait)) => args.types().next(),
        Some((i, DefKind::Impl { .. })) => {
            Some(tcx.type_of(i).instantiate(tcx, args).skip_norm_wip())
        }
        _ => None,
    }
}

/// The functions outside the standard library that it calls, but for closures: the program's
/// implementations of its traits (`Display`, `Write`, `Iterator`), by the type they are of.
fn by_std(w: &Walker<'_, '_>) -> HashMap<DefId, Vec<Instance>> {
    let tcx = w.cx.tcx;
    let mut out: HashMap<DefId, Vec<Instance>> = HashMap::new();
    for (inst, callers) in &w.callers {
        let did = rustc_internal::internal(tcx, inst.def.def_id());
        let outside = |k| !w.cx.std_crate(k) && !w.cx.stop_crate(k);
        if tcx.is_closure_like(did)
            || !outside(did.krate)
            || matches!(inst.kind, InstanceKind::Shim | InstanceKind::Virtual { .. })
            || !callers.iter().any(|c| {
                let of = rustc_internal::internal(tcx, c.def.def_id());
                w.cx.std_crate(of.krate)
            })
        {
            continue;
        }
        let of = self_type(tcx, *inst);
        if let Some(a) = of.and_then(|t| t.peel_refs().ty_adt_def()) {
            out.entry(a.did()).or_default().push(*inst);
        }
    }
    for v in out.values_mut() {
        v.sort_by_key(|i| i.mangled_name());
    }
    out
}

/// What the functions that are not entered call (the standard library's, the crypto set's),
/// those that call nothing included.
fn std_calls(w: &Walker<'_, '_>) -> HashMap<Instance, Vec<Instance>> {
    let std = |i: &Instance| {
        let k = rustc_internal::internal(w.cx.tcx, i.def.def_id()).krate;
        w.cx.std_crate(k) || w.cx.stop_crate(k) || matches!(i.kind, InstanceKind::Shim)
    };
    let mut out: HashMap<Instance, Vec<Instance>> = HashMap::new();
    for i in w.seen.iter().filter(|i| std(i)) {
        out.entry(*i).or_default();
    }
    for (inst, callers) in &w.callers {
        for c in callers.iter().filter(|c| std(c)) {
            out.entry(*c).or_default().push(*inst);
        }
    }
    out
}

/// The uses, each once: a use the value certainly comes to is no more one it may.
fn certain(uses: BTreeSet<ResultUse>) -> Vec<ResultUse> {
    let may = |u: &ResultUse| ResultUse {
        sure: false,
        ..u.clone()
    };
    let sure: BTreeSet<ResultUse> = uses.iter().filter(|u| u.sure).map(may).collect();
    let mut out = Vec::from_iter(uses);
    out.retain(|u| u.sure || !sure.contains(u));
    out
}

/// The calls whose results are asked for: those of the walked code into the crypto set whose
/// function has one of the knowledge base's names for hashing and for drawing at random
/// (`[results] of`).
pub(super) fn of(w: &Walker<'_, '_>) -> Vec<ResultOf> {
    let tcx = w.cx.tcx;
    let mut flow = Flow {
        w,
        tcx,
        bodies: HashMap::new(),
        seen: HashSet::new(),
        known: HashMap::new(),
        work: Default::default(),
        entered: Vec::new(),
        entered_at: HashMap::new(),
        again: HashMap::new(),
        left: HashMap::new(),
        referring: Default::default(),
        two_sided: Default::default(),
        by_std: by_std(w),
        std_calls: std_calls(w),
        runs_of: HashMap::new(),
        uses: BTreeSet::new(),
        open: BTreeSet::new(),
        hybrid: hybrid::Hybrid::new(w),
    };
    let mut callers: Vec<Instance> = w
        .seen
        .iter()
        .copied()
        .filter(|i| {
            let k = rustc_internal::internal(tcx, i.def.def_id()).krate;
            !matches!(
                i.kind,
                InstanceKind::Shim | InstanceKind::Virtual { .. } | InstanceKind::Intrinsic
            ) && !w.cx.std_crate(k)
                && !w.cx.stop_crate(k)
        })
        .collect();
    callers.sort_by_key(|i| i.mangled_name());
    let mut out = Vec::new();
    let mut hybrids = std::time::Duration::ZERO;
    for inst in callers {
        let Some(b) = flow.body(inst) else { continue };
        for (i, block) in b.body.blocks.iter().enumerate() {
            let TerminatorKind::Call { func, .. } = &block.terminator.kind else {
                continue;
            };
            let Some(call) = call_id(tcx, &b.body, &block.terminator) else {
                continue;
            };
            let Some(callee) =
                func.ty(b.body.locals())
                    .ok()
                    .and_then(|t| match t.kind_of().rigid() {
                        Some(RigidTy::FnDef(d, a)) => Instance::resolve(*d, a).ok(),
                        _ => None,
                    })
            else {
                continue;
            };
            let did = rustc_internal::internal(tcx, callee.def.def_id());
            let named = call.named.rsplit("::").next().unwrap_or_default();
            // (a wrapper's function, uuid's `new_v4`, is the operation it runs for its caller)
            let own = rustc_internal::internal(tcx, inst.def.def_id()).krate;
            let wrapper =
                did.krate != own && origins::wrapper_crate(tcx.crate_name(did.krate).as_str());
            if !matches!(tcx.def_kind(did), DefKind::Fn | DefKind::AssocFn)
                || !(wrapper || w.cx.kb_crate(did.krate) && origins::of_results("of", named))
            {
                continue;
            }
            flow.forget();
            let at = Value {
                inst,
                local: 0,
                path: Vec::new(),
                written: false,
                from: None,
                since: None,
            };
            let timer = std::time::Instant::now();
            flow.outputs(&at, &b.body, i, usize::MAX, &Vec::new(), true);
            flow.follow();
            flow.work = Default::default();
            let took = timer.elapsed().as_secs_f64();
            if took > 1.0 && std::env::var_os("RCBOM_DEBUG").is_some() {
                let f = instance_name(tcx, &inst);
                let (n, m) = (flow.known.len(), flow.bodies.len());
                eprintln!(
                    "rcbom-driver: result of {named} in {f}: {took:.1} s, {n} values, {m} bodies"
                );
            }
            let uses = certain(std::mem::take(&mut flow.uses));
            let open = std::mem::take(&mut flow.open).into_iter().collect();
            let timer = std::time::Instant::now();
            let mixed = origins::of_hybrid("agrees", named)
                .then(|| flow.mixed(&at, &b.body, i))
                .flatten();
            hybrids += timer.elapsed();
            out.push(ResultOf {
                call,
                function: instance_name(tcx, &inst),
                uses,
                open,
                mixed,
            });
        }
    }
    if std::env::var_os("RCBOM_DEBUG").is_some() {
        let (all, took) = (out.len(), hybrids.as_secs_f64());
        eprintln!("rcbom-driver: {all} results, of which hybrids took {took:.1} s");
    }
    out.sort();
    out.dedup();
    out
}
