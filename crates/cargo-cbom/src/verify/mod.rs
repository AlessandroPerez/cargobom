//! `cargo cbom verify`: reopen every file a CBOM cites and check that the code at
//! `line`/`offset` names what `symbol` says was found, so an off-by-one line or column fails.
//!
//! Where code is (the item it is in, the macros that write it, the call a step of an
//! instantiation chain is, a closure's extent) is not looked for in the text: the generator
//! gives what the compiler records of it, and each span of that record is read and held to what
//! the record says of it (`witness`). The verifier is independent of the analysis, whose
//! conclusions it checks; it takes the structure of the source from the compiler, as the
//! analysis does. What a path at a position names, and the values a call reads, it still reads
//! from the text.
//!
//! A code position must start a token (not inside an identifier, not after `::`), lie in code
//! (not in a comment or a literal), and begin a path (comments between its segments skipped, raw
//! identifiers read without `r#`) whose last segment is the symbol's name or an import alias of
//! it: from the file's `use` items, or from those of any file of its package or of the crate the
//! path goes through (`pub use ring::digest::digest as hash_it;` in `src/algs.rs`, a re-export
//! inside that crate, `pub use inner::DEEP as SHALLOW;`). Besides:
//! - the source line the context records (`line: `..``) is the line's, and the text at the
//!   position is the one it records (`code: `..``) when it records one; only the leading `[..]`
//!   tags of the context are read as tags, never the recorded source text;
//! - one asset has one occurrence per (position, symbol), as the generator writes them;
//! - a `[component] .. part of X` occurrence is where X is, or on the line where X was merged
//!   into a more specific name;
//! - a path qualified by a type the source imports from a crate of the CBOM (`Hmac::<Sha256>::`)
//!   is evidence only of what that crate, or one it depends on, provides. Crate names are those
//!   the dependencies of the package owning the file have there (`cargo metadata`), so two
//!   versions of one crate, and renamed dependencies, are told apart;
//! - a `Cargo.toml` position is the start of a key (a quoted key at its opening quote; not in a
//!   comment or a string) in the table the context names, in the manifest of the package it
//!   names; a `Cargo.lock` position is the `name` line of the locked version the context names;
//!   lines are compared without the `\r` of a CRLF file;
//! - a standard-library location (`/rustc/<commit>/..`) names the pinned toolchain's commit, and
//!   is read from its rust-src: a line a standard-library macro expands from names the symbol
//!   (`= __RUST_STD_INTERNAL_INIT;`), or uses a metavariable the invocation's line, which names
//!   the symbol, fills;
//! - "algorithm from X in the arguments": X is named in the code the call reads: the argument
//!   that carries the algorithm (the knowledge base's operation says which, the receiver of a
//!   method being the first; every argument and the receiver for other calls), the variables it
//!   reads through bindings in scope (the part a destructuring pattern binds, `let (p, q) =
//!   (..)`, `let Two { h, l } = ..`, also over a variable bound by a `let` of the whole value and
//!   not stored into after, `let (_, (_, a)) = t;`, and after a rest, `let [_, .., c] = ..`;
//!   both `#[cfg(..)]` siblings `let a = ..;`), the stores into them that may reach the call (an
//!   assignment, one whose value reads the variable keeping the value before, a `mem::swap` /
//!   `mem::replace` with another argument in a block around the read, of the variable or of the
//!   field read, `mem::swap(&mut s.a, &mut s.b)`, one on some ways only as a value beside the one
//!   before, a store through another binding that may point to the variable: `let r = &mut a; *r
//!   = v`, reborrows, copies, holders, `*f(&mut v) = x`, a method's returned borrow, `*s.a_mut()
//!   = x` into the field it borrows, `v = ..` for a read of `v[0]`), a store or a call of the
//!   file's function that replaces the place read on every way to it (in the read's block, or in
//!   blocks run whole around the store, `{ .. }`, `unsafe { .. }`, `let x = { .. }`); a variable
//!   lent as `&mut` to the file's function, what that function stores through the parameter (all
//!   its body names, where it does more with the parameter than store through it and read what
//!   it points to); an `Option` combinator's function (`o.map_or(&SHA512, |_|
//!   &SHA1)`, `o.map(fixed)`: the default and the function's value, not `o`'s unless the closure
//!   or the file's function reads its parameter); a `replace` or `take` method's value is the
//!   receiver's old one, not its argument; the file's functions and methods it calls, the method of a
//!   value of one of the file's types; the statics, consts and `const fn`s named, projected
//!   through the fields, tuple elements and array elements read (`TABLE[i].h`, `NESTED.inner.h`,
//!   `PAIRS[i].1`, `NAMED[i].1.h` with a literal beside, through a constant an initializer names,
//!   `[BASE, ..]`, a struct update's base `..BASE`, a `const fn`'s parameter it returns, a table
//!   iterated, `for c in TABLE.iter()`), also of other files and packages of the build (by the
//!   module path written, glob imports and `pub use` re-exports, glob ones too, a dependency the
//!   manifest renames; a one-letter name is a type parameter only when no path or `use` gives it;
//!   one not found in a package at hand names nothing); an instance's associated constant
//!   (`T::ALG` in `hash_c::<CFast>`: CFast's, else the trait's default); an index (`[i]`) is no
//!   value read. A call reading a value from elsewhere (a parameter, a variable lent to a call
//!   not followed, a field a method sets) has no claim "in the arguments" of a descriptor its
//!   code does not name; a constant of a crate whose sources are not at hand: named in the
//!   function at least.
//!   No other descriptor of the asset's primitive (nor a type the knowledge base gives one) is
//!   read instead. A claim that the values found are all (no unknown beside them) is held to a
//!   store through a pointer, or into a cell (`c.set(v)`, `c.replace(v)`, `*c.borrow_mut() =
//!   v`, `*m.lock().unwrap() = v`), that replaces the place on every way to the call; a member
//!   found beside others not followed may be the value before it; a
//!   container's element labelled `member: container, possible` (of several, `one of N`) may be
//!   any the container holds (R4.3: one place), whatever a store into an element replaced;
//! - a member of a boundary model (`.. from `Header.alg` (object: from `F`); the key's family
//!   (Hmac) allows these`): the call is one the knowledge base models (`[[boundary]]`) with its
//!   algorithm in the field cited; the asset is a variant of the model's enum whose key family
//!   is among those listed; the function the label cites (as a member's witness below, with the
//!   enum's other variants as the other values), the static of a table, or else the code the
//!   call reads, names it;
//! - an unknown algorithm's call is an operation the knowledge base lists (`[[operation]]`,
//!   `[[boundary]]`), or a use (`[[use]]`) of the API of a crypto package it does not model, or
//!   of an algorithm crate's it does not name;
//! - a member reaching the call from another function (`member: object`, `caller`, `fixed`,
//!   `dyn`, `container`, and `type-join`, `impl` at a call reading no field; one with no `member:`
//!   label as an `object` one): where the argument
//!   carrying the algorithm holds no value from elsewhere (a parameter, a variable lent to a
//!   call not followed, a constant of a crate not at hand, a static the program may change), it
//!   names no other descriptor of the primitive (nor a type the knowledge base gives one)
//!   instead (a variable lent as `&mut` into a local binding is lent to code not followed only
//!   when that binding is a method's receiver or a call's argument: stores through it are
//!   followed); a witness function (`member: object, from F`, `caller, passed by F`, `impl,
//!   possible (what F writes)`, `type-join, possible (a value F stores ..)`) of a package of the
//!   build (the program's or a dependency's; outside the standard library), not made by the
//!   compiler, exists (`<T as Tr>::m`, `Tr::m for T`: T's impl of Tr,
//!   or the trait's default body where T's impl writes no `m`) and can give X: its body names
//!   X, or reads a parameter that can hold it (not an integer, a string, bytes), or, returning or
//!   writing the object, has a result or a `&mut` parameter that can (a writer not replacing what
//!   it writes, on every way, with other descriptors only; any writer of the object, for a
//!   member beside others not followed);
//! - a static table's member ("one of the N in `T`", "stored in `static T`", `member: table`,
//!   `member: static`) is held by the static or const `T` of the package (the fields read, where
//!   the context reads some), and, where the argument carrying the algorithm reads no value from
//!   elsewhere, that code reads `T` and, through the fields it reads, X; a coercion ("`T` is
//!   coerced to `dyn Tr` at <span> as `text` line #..", or "in a static at ..", the static's
//!   item) is where the compiler has it: the span runs from a token's edge to a token's edge,
//!   starts with that text and is on a line of that fingerprint. Which type the expression
//!   there has is not asked of the text (a variable, a call's result, an alias): that is the
//!   compiler's typing;
//! - a pointer's `named at` is where the variable called is bound, the binding in scope (blocks,
//!   closures, nested functions, shadowing, `let f = f;`, a macro's `let`), or the statement
//!   storing it into the container it is read from (`map.insert("a", digest)`, also a field's,
//!   `t.map.insert(1, digest)`); a variable computed by code not followed (another crate's
//!   function, a labelled block) reads a variable bound there. The position named must name
//!   the function (by its name, an alias, or a macro invoked there whose body does), start
//!   with the text given and be on a line of the fingerprint given (`named at F:L:C as `..`
//!   line #..`: the line above may name the same function for another type in the same
//!   column); where the text does not lead from the call to it (a field a constructor sets, a
//!   pointer another function hands on, a macro's binding), the fact is not shown (below), no
//!   mismatch;
//! - a step of an instantiation chain (`instantiated by X at F:L:C as `text` (call of `f`, to
//!   L:C as `..` line #.., from .., caller at ..)`) is as the compiler records it: the code at
//!   the position starts with the text given and has the fingerprint given (of its column in
//!   its line), a macro writing it is as the record says (below), a closure or an `async` block
//!   built there holds the code instantiated in it, and the caller, named where the record
//!   says, holds the position. An instantiation detail citing an `[instantiation]`
//!   occurrence's position is of one of that position's assets. What an `[instantiation]`
//!   occurrence chooses is shown by its text (the code names a type that is the asset by
//!   itself, or is written with a type parameter in an instance an instantiation of its chain
//!   gave the asset) or by a use of its asset that cites it, among the uses reached through
//!   the same instance (those whose chain goes on as the occurrence's own); where neither
//!   shows it and uses of other assets of its kind cite it, it is verified as a fact the text
//!   does not show, and is no mismatch: a function two generic callers reach for one type is
//!   cited through one of them, and the function instantiated may run an algorithm of its own
//!   of that kind (a hybrid signature's Ed25519 beside its ML-DSA); an instance written
//!   `f::<..>` whose call's arguments set up assets of the asset's primitive
//!   (`Algorithm::hash(HmacSha256::new_from_slice(k)?, d)`) sets up this asset among them;
//! - the item an occurrence is in (`owner at <span> within L:C-L:C`) is named at the span,
//!   after `fn`, `static` or `const`, and holds the position; a closure or an `async` block,
//!   which has no name, starts with the text and has the fingerprint its record gives (`owner
//!   at <span> as `..` line #.. within L:C-L:C`), and holds the position between where it
//!   starts and where it ends; an item a macro writes is named in that macro's code or
//!   invocation, and the position is in the invocation. An occurrence several items share (one
//!   invocation writing each, with the operation in it) gives each one's, the others' by name
//!   (``owner `item` at ..``);
//! - a type alias is the one in scope where it is written: a block's own `type K = ..;`, else the
//!   module's (`m::K`: module `m`'s), else the package's; an impl's self type (of a context, of a
//!   witness) and a generic instance's type argument are compared whole, with their references
//!   and type arguments, where the code writes more than a name (`impl Put for &mut A` is no
//!   `<&'static Algorithm as Put>`'s, `apply(&mut a)` no `apply::<&Algorithm>`);
//! - a macro's code (`expanded from <span> as `text` line #.. (by macro m! at <span> line #..
//!   defined F:L-L, by derive D at <span> line #.., by rewrite await at <span> line #..)`) is
//!   written where the record says, in the expansions it lists, innermost first: each
//!   invocation has the fingerprint given and is its macro's (`m!`, the name in a
//!   `#[derive(..)]`, an attribute; what a rewrite of the language's syntax rewrites, unless a
//!   procedural macro around it writes that syntax), each definition a `macro_rules!`, a
//!   `macro` or a procedural macro's function, each span inside the definition or the
//!   invocation of an expansion around it (or the item an attribute or a derive around it is
//!   on), and the last invocation the position cited. Code that no procedural macro and no
//!   macro built into the compiler writes names the symbol.
//!
//! Verdicts: a position is verified exactly, or, where the text cannot tell identical
//! candidates apart (a method called on the result of a call of the same name), within a range
//! of them (counted apart, never as exact; the self-test counts a shift that lands only within
//! such a range as rejected, and shifts a detail once per function, position and text it
//! cites, not once per instance of a generic function citing the same). A shifted step, macro
//! or coercion detail whose position has the fingerprint recorded (the same column of a line
//! that reads the same) is as true: counted apart and printed (`AS TRUE`), not hidden.
//!
//! Not shown: the checks above are of two kinds. What a position and the positions its
//! context cites must read (a name, an alias, a macro's or a derive's path, a key, the line
//! recorded) is in the text, and a text that reads otherwise is a mismatch. What a value is
//! where it is used (which function a pointer holds, what type a receiver has, which
//! descriptor an argument carries, whether a macro writes the function named) is derived from
//! the text only as far as this reader follows it: where it follows, a value it finds to be
//! another is a mismatch; where it does not (it finds no value at all: a field set elsewhere, a
//! type alias of another file, a macro's invocation), the fact is the compiler's word. The
//! position is then verified and the fact printed and counted apart (`NOT SHOWN`, "verified
//! with a fact the text does not show"), never as a mismatch. The self-test counts a shifted
//! position or detail that passes only so as rejected, and says how many.
//!
//! So a call a procedural macro writes at a token it was handed that is not the call (the
//! literal of `hashed!("text")`, the name of the function an attribute is on): the compiler
//! has it there, and the text shows a literal or a definition. In an item such a macro writes
//! (the record of the item says so), and in the invocation of a procedural function-like
//! macro (`in the input of macro m! at ..`, the record of the position, checked as any
//! expansion and held to a macro the source does not declare), a position that does not read
//! its callee is verified with the call not shown. Anywhere else it is a mismatch. The
//! invocation that holds the position may be a declared macro's whose code invokes the
//! procedural one (`in the input of macro via! at .., which invokes macro m! at ..`: each
//! invocation after the first in the code or the invocation of one before it, the last the
//! procedural macro's), and what it holds may be where a macro's code is written (`expanded
//! from ..`), the invocation then being in that code.
//!
//! Not checked, by design (the walk, the value search and the knowledge base decide them, which
//! a reader of the text cannot redo): the reachability tier (`[reachable]`, `[present]`,
//! `rcbom:reachability`) and the artifacts an occurrence is tagged with; the provenance class of
//! key material (`key: rng`) and the findings drawn from it; which of the functions an asset
//! lists a call performs (a use is checked to be a function, not which one); a set's labels
//! (the member kind, `possible`, `one of N`, `selector: ..`) beyond the witnesses above; the
//! reason an unknown gives; an asset's registry name, but for a boundary model's (the
//! descriptor the call reads is checked, not the name the knowledge base gives it); the crate
//! segment of the enclosing item's path; a `static` witness of a `type-join` member. Nor does it
//! see an operation the CBOM leaves out: it checks what is cited.
//!
//! Known limits:
//! - A method call's own type arguments (`cipher.encrypt_padded_vec_mut::<Pkcs7>(..)`) are taken
//!   as the provider only when they provide the asset: the receiver, whose type the text does not
//!   give, may.
//! - A cell handed to a function by a shared borrow (`set(&c)` with `fn set(c: &Cell<A>)`,
//!   `RefCell`, `Mutex`), or written through a guard kept in a variable, is lent to code whose
//!   stores are not read: a member from another function read from it is not checked (R4.12),
//!   and a claim that a value of its initializer is the only one is not held to those stores.
//! - The check of "in the arguments" follows stores by the file's functions and inherent
//!   methods named in the function, not trait methods dispatched on a type the code does not
//!   say (`u.up()` on a `&mut dyn`, `t.up()` in a generic function): a value such a call
//!   replaces is still read as the variable's binding. The check of members from other
//!   functions takes such a call as a value from elsewhere (no check).
//! - A store through a pointer bound by a pattern, a loop or a condition (`if let Some(r) = o {
//!   *r = v }`, `for r in [&mut x]`), or through a function's result whose body is not one
//!   returned expression, is a possible store: the value before is still accepted. A member
//!   labelled beside others not followed is accepted where such a store replaces it on every way
//!   (the analysis may not have followed that store); only claims without an unknown are held
//!   to it.
//! - `type-join` and `impl` members (any value stored in a field of that type, or that a
//!   function writes) are checked against the call's code only where the call reads no field.
//!   A `dyn` member is checked to be at a call on an object of its trait (where the receivers'
//!   types are known), not on the object the coerced value reaches: moved to a call on another
//!   object of the same trait, it is accepted. At a path called with no argument (`<dyn Tr>::
//!   f()`) it is a mismatch: such a call has no receiver and no value an object could be.
//! - Witness functions are checked in the build's packages, not the standard library's, and by
//!   what their bodies name and their signatures can carry, not by whether the call's value
//!   comes through them.
//! - A coercion's detail is held to the place the compiler records of it, not to the type the
//!   expression there has, nor to whether its value is the one that reaches the call.
//! - A step of an instantiation chain is held to what the compiler records of its position,
//!   not to which function the code there calls: that the call at the position is of the
//!   function instantiated, with the type arguments the instance has, is the compiler's
//!   resolution, which the text is not asked again. A closure's index is not counted against
//!   the closures of its parent's body.
//! - In the standard library, compiled with functions put into their callers, a position need
//!   not be inside the item that runs it: not checked there.
//! - That a claim without an unknown lists every value that may reach the call is not checked,
//!   only that no store the verifier reads replaced the claimed value on every way: a value
//!   stored at a constant index before a read at a variable index (`a[0] = &SHA512; digest(a[i],
//!   ..)`), or by code the verifier does not read (another crate's function given `&mut v`, a
//!   cell's guard kept in a variable), may be left out.
//! - A boundary model's member is checked as its variant (`Algorithm::HS256` for HMAC-SHA-256)
//!   named where the label says, by the variant's last segment: a function's body naming it, or
//!   a parameter it passes on, is enough, as for descriptors; a value built by the model's crate
//!   (`Header::default()`, a `FromStr` of a string) is not checked.
//! - Coercions not read: a `match` arm whose type only another arm gives (`E::B =>
//!   Box::new(U)` with `E::A(p) => p`); the closure-parameter rule takes the type named on the
//!   line before the closure for the parameter's.
//! - Correct positions still rejected: a store through an `Option` holder re-pointed before the
//!   write (`o = Some(&mut g); if let Some(r) = o { *r = v }`), a write through a holder after a
//!   chain of reborrows.
//! - A store through a pointer a struct pattern binds (`let S { a, .. } = &mut s; *a = v`) or a
//!   `Box` holding the pointer is a possible store: the value before is still accepted.
//! - `#[cfg(..)]` is not evaluated (both `#[cfg]` sibling `let`s are read). A shifted position that lands on an identical line that the
//!   configuration removes (`#[cfg(any())] let d = Sha256::digest(data);` just above the same
//!   statement) is accepted by the self-test. The generator never cites such code (rustc does not
//!   compile it), so this weakens the self-test only, not the check of the CBOM's positions.
//! - Imports are read per file, not per scope. When a file binds a name to several crates
//!   (`use sha1::Sha1 as H;` in one module, `use sha2::Sha256 as H;` in another), any of them may
//!   provide the asset. When the name may be the program's own (a definition or a generic
//!   parameter in the file, a `crate::`/`self::`/`super::` import, a module, a glob import), the
//!   provider rule makes no check.
//! - Of a dependency key, the kind of table is checked, not which `[target.'cfg(..)'.*]` table it
//!   is in (the context does not record it), nor the features the context lists.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;

use anyhow::Result;
use rcbom_kb::Kb;
use regex::Regex;
use serde_json::Value;

/// What `Files::find_item` is asked: the package's directory, the module, the item's name, how
/// many re-exports deep.
type FoundKey = (PathBuf, Vec<String>, String, usize);
/// An item `Files::find_item` found: its file, its extent in the file's code, its module.
type FoundItem = (PathBuf, (usize, usize), Vec<String>);

#[derive(Clone)]
struct Occ {
    component: String,
    component_ref: String,
    location: String,
    line: usize,
    offset: usize,
    symbol: String,
    context: String,
}

macro_rules! re {
    ($s:expr) => {{
        static R: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| Regex::new($s).unwrap());
        &*R
    }};
}

/// A pattern built at run time (a name between word boundaries, a path as it may be written),
/// compiled once: the checks build the same few for every position, and compiling one costs
/// more than every match made with it.
fn compiled(pattern: &str) -> Result<Rc<Regex>, regex::Error> {
    thread_local! {
        static COMPILED: std::cell::RefCell<HashMap<String, Rc<Regex>>> = Default::default();
    }
    COMPILED.with(|c| {
        if let Some(r) = c.borrow().get(pattern) {
            return Ok(r.clone());
        }
        let r = Rc::new(Regex::new(pattern)?);
        c.borrow_mut().insert(pattern.to_string(), r.clone());
        Ok(r)
    })
}

mod advisories;
mod check;
mod files;
mod lex;
mod macros;
mod manifest;
mod members;
mod purpose;
mod reads;
mod source;
mod stores;
mod types;
mod witness;

use lex::*;
use macros::*;
use manifest::*;
use rcbom_analysis::parts;
use reads::*;
use source::*;
use stores::*;
use types::*;

/// A package's `#[path]` modules and `include!`d files (see `Files::pkg_mods`).
#[derive(Default)]
struct PkgMods {
    paths: Vec<(PathBuf, PathBuf, String)>,
    included: HashSet<PathBuf>,
}

/// A constant `Files::resolve_foreign` looks for: the package directory and module where it is
/// named (None: modules not known), the path written before it, its name, the fields read of it.
type Pending = (
    PathBuf,
    Option<Vec<String>>,
    Vec<String>,
    String,
    Option<String>,
);

/// Where `Files::resolve_foreign` found one: the file, the item's extent, its module.
type Spot = (PathBuf, (usize, usize), Option<Vec<String>>);

/// What the CBOM says about packages: which assets each provides, and its dependencies.
struct Graph {
    /// bom-refs of the packages that are components of the CBOM
    packages: HashSet<String>,
    /// a library's bom-ref -> its `name`, `version` and `purl`
    libraries: HashMap<String, [String; 3]>,
    depends_on: HashMap<String, Vec<String>>,
    /// asset bom-ref -> package bom-refs providing it
    providers: HashMap<String, HashSet<String>>,
    /// asset bom-ref -> its algorithm family
    family: HashMap<String, String>,
    /// asset bom-ref -> its primitive (`hash`, `ae`, `signature`, ..)
    primitive: HashMap<String, String>,
    /// asset bom-ref -> its `cryptoFunctions`, and whether it is reachable (its functions are
    /// then those of its reachable occurrences or entries)
    functions: HashMap<String, (Vec<String>, bool)>,
    /// what the CBOM cites in each item: the item an occurrence is in, and the last name of
    /// its symbol
    cited_in: HashSet<(String, String)>,
}

impl Graph {
    fn closure(&self, r: &str) -> HashSet<String> {
        let mut seen = HashSet::new();
        let mut stack = vec![r.to_string()];
        while let Some(x) = stack.pop() {
            if !seen.insert(x.clone()) {
                continue;
            }
            for d in self.depends_on.get(&x).into_iter().flatten() {
                if d.starts_with("pkg:") {
                    stack.push(d.clone());
                }
            }
        }
        seen
    }
}

/// The crate names each package's code sees, from `cargo metadata`: package id -> crate
/// identifier -> bom-refs of the packages it names (its own library, its dependencies under
/// their extern names: `sha2_11 = { package = "sha2" }` is `sha2_11`).
type Externs = HashMap<String, HashMap<String, Vec<String>>>;

/// Library crate name -> bom-refs of the packages whose library it is (`aws_lc_rs` is
/// aws-lc-rs's), from `cargo metadata`.
type Libs = HashMap<String, Vec<String>>;

pub fn run(cbom: &Path, manifest_path: &Path, self_test: bool) -> Result<()> {
    let doc: Value = serde_json::from_slice(&std::fs::read(cbom)?)?;
    // what the CBOM was made of: the platform (its dependency tables), features and members
    let run_prop = |name: &str| -> Option<&str> {
        doc["metadata"]["properties"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|p| p["name"] == name)
            .and_then(|p| p["value"].as_str())
    };
    let list = |name: &str| -> Vec<String> {
        run_prop(name)
            .into_iter()
            .flat_map(|s| s.split(','))
            .filter(|f| !f.is_empty())
            .map(str::to_string)
            .collect()
    };
    let kb = Kb::seed()?;
    // the toolchain the CBOM was made with reads the packages here too, where this machine has
    // it (the project's directory may select another, whose cargo keeps them elsewhere)
    if let Some(t) = run_prop("rcbom:run:toolchain").filter(|t| *t != "none")
        && std::process::Command::new("rustc")
            .env("RUSTUP_TOOLCHAIN", t)
            .arg("-vV")
            .output()
            .is_ok_and(|o| o.status.success())
    {
        rcbom_manifest::use_toolchain(t);
    }
    let sel = rcbom_manifest::Selection {
        target: match run_prop("rcbom:run:target") {
            Some(t) => t.to_string(),
            None => rcbom_manifest::host_triple()?,
        },
        cross: false,
        features: list("rcbom:run:features"),
        all_features: run_prop("rcbom:run:all-features") == Some("true"),
        no_default_features: run_prop("rcbom:run:no-default-features") == Some("true"),
        packages: list("rcbom:run:members"),
    };
    let man = rcbom_manifest::load_locked(manifest_path, &sel, &kb)?;
    let (externs, libs, roots, bins) = match load_externs(manifest_path, &sel) {
        Some((e, l, r, b)) => (Some(e), Some(l), Some(r), b),
        None => {
            eprintln!("verify: cargo metadata failed; crate names are resolved by package name");
            (None, None, None, HashSet::new())
        }
    };
    let mut graph = Graph {
        packages: HashSet::new(),
        libraries: HashMap::new(),
        depends_on: HashMap::new(),
        providers: HashMap::new(),
        family: HashMap::new(),
        primitive: HashMap::new(),
        functions: HashMap::new(),
        cited_in: HashSet::new(),
    };
    // (an algorithm's `nistQuantumSecurityLevel` is the category the knowledge base states for
    // its family and name, and there is none where it states none)
    let mut levels: Vec<String> = Vec::new();
    // the components, and the root package (`metadata.component`)
    let root = doc["metadata"]["component"].clone();
    for c in doc["components"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(std::iter::once(&root).filter(|r| r.is_object()))
    {
        let Some(r) = c["bom-ref"].as_str() else {
            continue;
        };
        match c["type"].as_str() {
            Some("library" | "application") => {
                graph.packages.insert(r.to_string());
                if c["type"] == "library" {
                    let f = |k: &str| c[k].as_str().unwrap_or("").to_string();
                    graph
                        .libraries
                        .insert(r.to_string(), [f("name"), f("version"), f("purl")]);
                }
            }
            Some("cryptographic-asset") => {
                // or the property for a family `algorithmFamily` cannot say (`TLS-PRF`)
                let prop = c["properties"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find_map(|p| {
                        (p["name"] == "rcbom:algorithm-family")
                            .then(|| p["value"].as_str())
                            .flatten()
                    });
                let family = c["cryptoProperties"]["algorithmProperties"]["algorithmFamily"]
                    .as_str()
                    .or(prop);
                if let Some(f) = family {
                    graph.family.insert(r.to_string(), f.to_string());
                }
                if c["cryptoProperties"]["assetType"] == "algorithm" {
                    let name = c["name"].as_str().unwrap_or("");
                    let said =
                        c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"]
                            .as_u64();
                    let stated = kb
                        .quantum_category(family.unwrap_or(""), name)
                        .map(|q| u64::from(q.category));
                    if said != stated {
                        let show = |v: Option<u64>| v.map_or("none".to_string(), |n| n.to_string());
                        levels.push(format!(
                            "LEVEL {name} {r}: nistQuantumSecurityLevel is {}, the knowledge \
                             base states {} for it",
                            show(said),
                            show(stated)
                        ));
                    }
                }
                if let Some(p) = c["cryptoProperties"]["algorithmProperties"]["primitive"].as_str()
                {
                    graph.primitive.insert(r.to_string(), p.to_string());
                }
                let prop = |n: &str| {
                    c["properties"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .find(|p| p["name"] == n)
                        .and_then(|p| p["value"].as_str())
                };
                if let Some(fs) =
                    c["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"].as_array()
                {
                    graph.functions.insert(
                        r.to_string(),
                        (
                            fs.iter()
                                .filter_map(|f| f.as_str().map(str::to_string))
                                .collect(),
                            prop("rcbom:reachability") == Some("reachable"),
                        ),
                    );
                }
            }
            _ => {}
        }
    }
    for d in doc["dependencies"].as_array().into_iter().flatten() {
        let r = d["ref"].as_str().unwrap_or("").to_string();
        let on: Vec<String> = d["dependsOn"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        for a in d["provides"].as_array().into_iter().flatten() {
            if let Some(a) = a.as_str() {
                graph
                    .providers
                    .entry(a.to_string())
                    .or_default()
                    .insert(r.clone());
            }
        }
        graph.depends_on.insert(r, on);
    }
    let mut occs = Vec::new();
    let mut without_line = 0;
    for c in doc["components"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(std::iter::once(&root).filter(|r| r.is_object()))
    {
        for o in c["evidence"]["occurrences"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let (Some(line), Some(offset)) = (o["line"].as_u64(), o["offset"].as_u64()) else {
                // the generator gives every occurrence a position: one without is not evidence
                without_line += 1;
                println!(
                    "MISMATCH {} {}: an occurrence without a line and offset",
                    c["name"].as_str().unwrap_or(""),
                    o["location"].as_str().unwrap_or("")
                );
                continue;
            };
            occs.push(Occ {
                component: c["name"].as_str().unwrap_or("").into(),
                component_ref: c["bom-ref"].as_str().unwrap_or("").into(),
                location: o["location"].as_str().unwrap_or("").into(),
                line: line as usize,
                offset: offset as usize,
                symbol: o["symbol"].as_str().unwrap_or("").into(),
                context: o["additionalContext"].as_str().unwrap_or("").into(),
            });
        }
    }
    for o in &occs {
        let ctx = split_context(&o.context);
        let details = ctx.details.strip_prefix(ctx.tags).unwrap_or(ctx.details);
        let last = o.symbol.rsplit("::").next().unwrap_or(&o.symbol);
        // (the item the occurrence names, and the others it is in: one file compiled in two
        // crates gives each position an item of each)
        let own = details
            .strip_prefix("in ")
            .and_then(|d| parts(d).into_iter().next());
        let others = parts(details)
            .into_iter()
            .filter_map(witness::owner_detail)
            .filter_map(|(item, _)| item);
        for item in own.into_iter().chain(others) {
            graph.cited_in.insert((item.to_string(), last.to_string()));
        }
    }
    let mut at_pos: HashMap<(String, usize, usize), Vec<usize>> = HashMap::new();
    let mut at_line: HashMap<(String, usize), Vec<usize>> = HashMap::new();
    for (i, o) in occs.iter().enumerate() {
        at_pos
            .entry((o.location.clone(), o.line, o.offset))
            .or_default()
            .push(i);
        at_line
            .entry((o.location.clone(), o.line))
            .or_default()
            .push(i);
    }
    // (each with the steps it cites after that one: the instance it was reached through is the
    // one whose own chain those are)
    let mut cited: HashMap<Pos, HashSet<(String, Vec<Pos>)>> = HashMap::new();
    for o in &occs {
        for steps in instantiations(&o.context) {
            for (k, at) in steps.iter().enumerate() {
                cited
                    .entry(at.clone())
                    .or_default()
                    .insert((o.component_ref.clone(), steps[k + 1..].to_vec()));
            }
        }
    }
    let mut files = Files {
        man: &man,
        kb: &kb,
        externs,
        libs,
        bins,
        toolchain: None,
        cache: HashMap::new(),
        pkg_binds: HashMap::new(),
        pkg_aliases: HashMap::new(),
        roots,
        pkg_mods: HashMap::new(),
        std_items: HashMap::new(),
        chains: HashMap::new(),
        found_items: HashMap::new(),
        open_fns: HashMap::new(),
        said: Vec::new(),
        forced: None,
        occs: &occs,
        at_pos,
        at_line,
        cited,
        post_quantum: post_quantum(&doc),
        graph,
        inst: Vec::new(),
        alg_arg: None,
        by_value: false,
        by_macro: false,
        handed: Vec::new(),
    };
    let mut bad = 0;
    let mut ranged = 0;
    let mut not_shown = 0;
    let mut verified = vec![false; occs.len()];
    for (i, o) in occs.iter().enumerate() {
        RANGED.with(|r| r.set(false));
        take_unshown();
        let checked = files.check(i, o.line, o.offset);
        let facts = take_unshown();
        if checked.is_ok() && !facts.is_empty() {
            // the position is the one the context says; a fact it states is the compiler's
            // word, which the text does not show
            not_shown += 1;
            println!(
                "NOT SHOWN {} {}:{}:{}: {}",
                o.component,
                o.location,
                o.line,
                o.offset,
                facts.join("; ")
            );
        }
        match checked {
            Ok(()) if RANGED.with(|r| r.get()) => {
                // identical candidates the context cannot tell apart: a range, not exact
                verified[i] = true;
                ranged += 1;
                println!(
                    "RANGE {} {}:{}:{}: one of identical candidates",
                    o.component, o.location, o.line, o.offset
                );
            }
            Ok(()) => verified[i] = true,
            Err(e) => {
                bad += 1;
                println!(
                    "MISMATCH {} {}:{}:{}: {e}",
                    o.component, o.location, o.line, o.offset
                );
            }
        }
    }
    println!(
        "{}: {} positions verified, {} mismatched, {} occurrences without a line, {} within a range \
         of identical candidates{}",
        cbom.display(),
        occs.len() - bad - ranged,
        bad,
        without_line,
        ranged,
        if not_shown > 0 {
            format!(", {not_shown} verified with a fact the text does not show")
        } else {
            String::new()
        }
    );
    for l in &levels {
        println!("{l}");
    }
    let mut bad = bad + without_line + levels.len();
    // the advisories: each verdict, and the calls that lead to what is reached
    let advisories = advisories::entries(&doc);
    let refs: HashSet<String> = doc["components"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(std::iter::once(&root))
        .filter_map(|c| c["bom-ref"].as_str().map(str::to_string))
        .collect();
    let mut chains: Vec<(&str, &str)> = Vec::new();
    for e in &advisories {
        if let Err(why) = e.check(&refs) {
            bad += 1;
            println!("MISMATCH {}: {why}", e.of);
        }
        for c in &e.chains {
            take_unshown();
            match files.check_chain(c) {
                Ok(()) => chains.push((&e.of, c)),
                Err(why) => {
                    bad += 1;
                    println!("MISMATCH {}: {why}", e.of);
                }
            }
        }
    }
    if !advisories.is_empty() {
        println!(
            "{}: {} advisories, {} chains of calls verified",
            cbom.display(),
            advisories.len(),
            chains.len()
        );
    }
    if self_test {
        for (dl, dc, what) in [
            (1i64, 0i64, "line +1"),
            (-1, 0, "line -1"),
            (0, 1, "column +1"),
            (0, -1, "column -1"),
        ] {
            // only positions that verified: a mismatched one would count its shifts as caught
            let shifted: Vec<_> = (0..occs.len())
                .filter(|&i| verified[i])
                .filter_map(|i| {
                    let o = &occs[i];
                    let l = usize::try_from(o.line as i64 + dl)
                        .ok()
                        .filter(|&l| l >= 1)?;
                    let c = usize::try_from(o.offset as i64 + dc).ok()?;
                    Some((i, l, c))
                })
                .collect();
            let (mut caught, mut in_range, mut unread) = (0, 0, 0);
            for &(i, l, c) in &shifted {
                RANGED.with(|r| r.set(false));
                take_unshown();
                let ok = files.check(i, l, c).is_ok();
                let facts = take_unshown();
                if ok && RANGED.with(|r| r.get()) {
                    // not confirmed: one of identical candidates (a range)
                    caught += 1;
                    in_range += 1;
                } else if !ok {
                    caught += 1;
                } else if !facts.is_empty() {
                    // not confirmed: the text there reads as the context says and does not
                    // show the fact that would tell the two positions apart
                    caught += 1;
                    unread += 1;
                } else {
                    let o = &occs[i];
                    println!(
                        "ACCEPTED {what}: {} {}:{}:{} -> {}:{} symbol={}",
                        o.component, o.location, o.line, o.offset, l, c, o.symbol
                    );
                }
            }
            println!(
                "self-test {what}: {caught}/{} shifted positions rejected ({in_range} of them \
                 only placed within a range of identical candidates{})",
                shifted.len(),
                if unread > 0 {
                    format!(", {unread} only where the text does not show a fact")
                } else {
                    String::new()
                }
            );
        }
        // the positions the details give: where a generic instance was instantiated
        // (`instantiated by X at F:L:C`), where a function pointer was named (`named at
        // F:L:C`), where a type was coerced, and every span of the compiler's record (where a
        // macro's code is written, each invocation around it, where an item is named)
        for (dl, dc, what) in [
            (1i64, 0i64, "detail line +1"),
            (-1, 0, "detail line -1"),
            (0, 1, "detail column +1"),
            (0, -1, "detail column -1"),
        ] {
            let (mut caught, mut total, mut also_true, mut unread) = (0, 0, 0, 0);
            for (i, o) in occs.iter().enumerate().filter(|&(i, _)| verified[i]) {
                for Moved {
                    context: shifted,
                    part,
                    marked,
                    cited,
                } in moved(&o.context, dl, dc)
                {
                    total += 1;
                    RANGED.with(|r| r.set(false));
                    take_unshown();
                    let ok = files
                        .check_with(i, o.line, o.offset, Some(&shifted))
                        .is_ok();
                    let facts = take_unshown();
                    if !ok || RANGED.with(|r| r.get()) {
                        caught += 1;
                    } else if !facts.is_empty() {
                        // (the shifted position reads as the cited one does, and the text does
                        // not show the fact that would tell them apart: not confirmed)
                        caught += 1;
                        unread += 1;
                    } else if marked {
                        // the shifted position has the fingerprint the compiler's has (the
                        // same column of a line that reads the same): the claim is as true, no
                        // wrong position; printed, not hidden
                        total -= 1;
                        also_true += 1;
                        println!(
                            "AS TRUE {what}: {} {}:{}:{} cites {}",
                            o.component, o.location, o.line, o.offset, part
                        );
                    } else {
                        println!(
                            "ACCEPTED {what}: {} {}:{}:{} cites {}",
                            o.component, o.location, o.line, o.offset, cited
                        );
                    }
                }
            }
            let unread = if unread > 0 {
                format!(" ({unread} of them only where the text does not show a fact)")
            } else {
                String::new()
            };
            if also_true > 0 {
                println!(
                    "self-test {what}: {caught}/{total} shifted positions rejected ({also_true} \
                     more landed on the same column of a line that reads the same, as true){unread}"
                );
            } else {
                println!("self-test {what}: {caught}/{total} shifted positions rejected{unread}");
            }
        }
    }
    if self_test && !chains.is_empty() {
        for (dl, dc, what) in [
            (1i64, 0i64, "line +1"),
            (-1, 0, "line -1"),
            (0, 1, "column +1"),
            (0, -1, "column -1"),
        ] {
            let (mut caught, mut total, mut also_true) = (0, 0, 0);
            for (of, chain) in &chains {
                for m in moved(chain, dl, dc) {
                    total += 1;
                    take_unshown();
                    if files.check_chain(&m.context).is_err() {
                        caught += 1;
                    } else if m.marked {
                        total -= 1;
                        also_true += 1;
                        println!("AS TRUE chain {what}: {of} cites {}", m.part);
                    } else {
                        println!("ACCEPTED chain {what}: {of} cites {}", m.cited);
                    }
                }
            }
            println!(
                "self-test chain {what}: {caught}/{total} shifted positions rejected{}",
                if also_true > 0 {
                    format!(
                        " ({also_true} more landed on the same column of a line that reads the \
                         same, as true)"
                    )
                } else {
                    String::new()
                }
            );
        }
    }
    if bad > 0 {
        if levels.is_empty() {
            anyhow::bail!("{bad} positions do not match the source");
        }
        anyhow::bail!(
            "{bad} claims do not match: {} security levels the knowledge base states otherwise, \
             {} positions",
            levels.len(),
            bad - levels.len()
        );
    }
    Ok(())
}

/// A context with one of the positions its details cite moved by a line or a column.
struct Moved {
    context: String,
    /// The detail, from the position on.
    part: String,
    /// The position has a fingerprint of its line.
    marked: bool,
    /// As the detail cites it, unmoved.
    cited: String,
}

fn post_quantum(doc: &Value) -> HashSet<String> {
    let all = doc["components"].as_array().into_iter().flatten();
    all.filter(|c| {
        let a = &c["cryptoProperties"]["algorithmProperties"];
        a["primitive"] == "kem" && a["nistQuantumSecurityLevel"].as_u64() > Some(0)
    })
    .filter_map(|c| Some(c["name"].as_str()?.to_string()))
    .collect()
}

/// The contexts the self-test tries: each position the details give, moved by `dl` lines or
/// `dc` columns. One for each function, position and text cited: the instances of a generic
/// function cite the same lines (thousands, in a chain of macro-made types).
fn moved(context: &str, dl: i64, dc: i64) -> Vec<Moved> {
    let mut out = Vec::new();
    let mut tried = HashSet::new();
    // (with whether the position has a fingerprint of its own: a step's is after where its span
    // ends, a span's after its text; a naming's is its own: `named at F:L:C as `..` line #..`)
    let steps = re!(
        r"(?:(?:instantiated by|reached from) .*? at|named at) [^\s;]+?:(\d+)(?::(\d+))?(?: as `[^`]*`)?( line #[0-9a-f]{8})?(?: \(|;|$)"
    )
    .captures_iter(context)
    .map(|m| {
        let marked = m.get(3).is_some()
            || re!(r"^[a-z ]+(?: of `[^`]*`)?, to \d+:\d+(?: as `[^`]*`)? line #")
                .is_match(&context[m.get(0).map_or(0, |g| g.end())..]);
        (m, marked)
    });
    let spans = re!(
        r"(?:(?:used|mixed|also): [^;]*? at|expanded (?:`[^`]*` )?from|owner(?: `[^`]*`)? at|caller at|, from|by (?:macro|derive|attribute|rewrite) \S+ at|coerced to `[^`]+` (?:in a static )?at) [^\s;]+?:(\d+):(\d+)-\d+:\d+(?: as `[^`]*`)?( line #[0-9a-f]{8})?"
    )
    .captures_iter(context)
    .map(|m| {
        let marked = m.get(3).is_some();
        (m, marked)
    });
    for (m, marked) in steps.chain(spans) {
        // the line, or the column where one is given
        let (by, at) = if dc == 0 {
            (dl, m.get(1))
        } else {
            (dc, m.get(2))
        };
        let Some(at) = at else {
            continue;
        };
        let n = at.as_str().parse::<i64>().unwrap_or(0) + by;
        if n < i64::from(dc == 0) {
            continue;
        }
        let shifted = format!("{}{n}{}", &context[..at.start()], &context[at.end()..]);
        // landing on another detail the occurrence itself gives (a pointer named in both arms
        // of a `match`): a copy of a correct detail, not a wrong one
        let start = m.get(0).map_or(0, |g| g.start());
        let part_end = shifted[start..]
            .find(';')
            .map_or(shifted.len(), |e| start + e);
        let part = shifted[start..part_end].to_string();
        if context.split("; ").any(|p| p.ends_with(&part)) {
            continue;
        }
        if !tried.insert(
            re!(r"::<[^<>;]*(?:<[^<>;]*>[^<>;]*)*>")
                .replace_all(&part, "")
                .into_owned(),
        ) {
            continue;
        }
        out.push(Moved {
            context: shifted,
            part,
            marked,
            cited: m[0].trim_end_matches(';').to_string(),
        });
    }
    out
}

/// What a character of a Rust source is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Code,
    Comment,
    /// a string or character literal
    Literal,
}

/// A name a `use` or `extern crate` item binds, and the path it imports (`use a::{b::c as d}`
/// binds `d` to `a::b::c`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    name: String,
    path: Vec<String>,
}

struct Source {
    /// the lines, without the `\r` of a CRLF line end
    lines: Vec<String>,
    /// per line, per char
    class: Vec<Vec<Class>>,
    /// Rust: the names the file's `use` and `extern crate` items bind
    binds: Vec<Binding>,
    /// Rust: the names the file defines (types, traits, modules) or declares as generic
    /// parameters, which may shadow an import
    locals: HashSet<String>,
    /// `Cargo.toml`: its keys
    toml: Vec<TomlKey>,
    /// Rust: where each `use` or `extern crate` item is, from (line, col) to (line, col)
    /// (1-based lines, 0-based char columns, end exclusive): a path there is an import, not a use
    use_spans: Vec<((usize, usize), (usize, usize))>,
    /// Rust: the items with a body (functions, statics, consts, impl blocks, traits, modules,
    /// `macro_rules!`), where a position's enclosing item is looked up
    items: Vec<Item>,
    /// Rust: the file's chars with comments and literals blanked (line breaks kept), and the
    /// index of each line's first char in it
    code: Vec<char>,
    line_start: Vec<usize>,
    /// Rust: the bindings of each function read so far (`fn_scope`), by its start
    scopes: std::cell::RefCell<HashMap<usize, Rc<FnScope>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemKind {
    Fn,
    Static,
    Impl,
    Trait,
    Mod,
    /// a type's definition (`struct S`, `enum E`, `union U`, `type T`): its keyword only
    TypeDef,
    Macro,
    /// a macro's invocation (`thread_local! { .. }`): the items it makes are named by it
    MacroCall,
}

/// An item of a Rust file, from its keyword to the end of its body ((line, col), end
/// exclusive), with its name: a function's, static's or const's, a trait's, a module's, a
/// `macro_rules!`'s; for an impl block, the last segment of its self type (and `trait_name`,
/// the trait's).
#[derive(Debug)]
struct Item {
    kind: ItemKind,
    name: String,
    trait_name: Option<String>,
    start: (usize, usize),
    end: (usize, usize),
}

struct Files<'a> {
    man: &'a rcbom_manifest::Manifest,
    kb: &'a Kb,
    externs: Option<Externs>,
    libs: Option<Libs>,
    /// The crate names of the workspace's binaries, from `cargo metadata`.
    bins: HashSet<String>,
    /// The pinned toolchain's sysroot and commit, for `/rustc/<commit>/library/..` locations;
    /// read when first needed
    toolchain: Option<Option<(PathBuf, String)>>,
    cache: HashMap<PathBuf, Option<Rc<Source>>>,
    /// the `use` bindings of every Rust file of a package, by package directory
    pkg_binds: HashMap<PathBuf, Rc<Vec<Binding>>>,
    /// the type aliases of a package, by package directory: name -> what they stand for
    pkg_aliases: HashMap<PathBuf, Rc<HashMap<String, Vec<String>>>>,
    /// the root files of every target of the build (`src/lib.rs`, `src/bin/x.rs`), from
    /// `cargo metadata`
    roots: Option<Vec<PathBuf>>,
    /// a package's `#[path = ".."] mod name;` declarations, by package directory: (declaring
    /// file, the file named, the module's name); and the files an `include!` reads
    pkg_mods: HashMap<PathBuf, Rc<PkgMods>>,
    /// standard-library paths checked (`std_item`)
    std_items: HashMap<String, bool>,
    /// `module_chains` of a file, as asked for the file itself (depth 0).
    chains: HashMap<PathBuf, Option<Vec<Vec<String>>>>,
    /// `find_item`'s answers: a name looked up through a package's re-exports is asked for
    /// again along every path of globs that leads to its module.
    found_items: HashMap<FoundKey, Option<Vec<FoundItem>>>,
    /// (package, function path) -> whether it runs for a type its caller gives
    /// (`runs_for_a_type`)
    open_fns: HashMap<(String, String), bool>,
    /// The crates the context under check says the package of (`[crate webpki: rustls-webpki
    /// 0.103.1]`): crate name -> (package, version) of each it names (`packages_named`).
    said: Vec<(String, Vec<(String, String)>)>,
    /// The one package a crate's name stands for while a check is tried with each of several
    /// (`check_witness_of`): the crate, the package's directory.
    forced: Option<(String, PathBuf)>,
    occs: &'a [Occ],
    at_pos: HashMap<(String, usize, usize), Vec<usize>>,
    at_line: HashMap<(String, usize), Vec<usize>>,
    /// (location, line, column) -> the assets whose details cite it (`instantiated by X at
    /// F:L:C`)
    cited: HashMap<Pos, HashSet<(String, Vec<Pos>)>>,
    /// The KEMs that the CBOM gives one of NIST's security categories, by name.
    post_quantum: HashSet<String>,
    graph: Graph,
    /// the type arguments of the generic function's instance the occurrence being checked is
    /// in, by the function's type parameters (`Reads::inst`)
    inst: Vec<(String, String)>,
    /// the argument of the occurrence's call that carries the algorithm (`alg_arg`)
    alg_arg: Option<usize>,
    /// The occurrence being checked has its algorithm from a value that reaches the call from
    /// other functions (or is a part of one that has): no instance's arguments choose it.
    by_value: bool,
    /// A procedural macro, or one built into the compiler, is among what writes the code last
    /// read by `check_written` (set there, cleared by who asks).
    by_macro: bool,
    /// The invocations that hold what a procedural function-like macro may have been handed,
    /// of the occurrence being checked (its `in the input of ..` details, each checked).
    handed: Vec<witness::Extent>,
}

/// A position a detail cites: file, line, column.
type Pos = (String, usize, usize);

/// The positions an occurrence's details cite as instantiations (`instantiated by X at F:L:C`),
/// in their order: the instance the occurrence is in was reached through the first, that one's
/// through the next. A chain for each way the details give. A detail that names the item it
/// goes on from (`` `f::<..>` instantiated by Y at .. ``) starts the next way: from the start
/// for another instance of the occurrence's own function, and for an item an earlier step
/// names as its instantiator (another instance of that caller, a closure two chains part at),
/// after the steps up to that one, which the two ways share.
fn instantiations(context: &str) -> Vec<Vec<Pos>> {
    let mut chains: Vec<Vec<Pos>> = Vec::new();
    // (the last way's instantiators, step by step)
    let mut by: Vec<String> = Vec::new();
    for m in re!(
        r"(?:`([^`]*)` )?instantiated by (.*?) at ([^\s;]+?):(\d+):(\d+)(?: as `[^`]*`)?(?: \(|;|$)"
    )
    .captures_iter(context)
    {
        let at = (
            m[3].to_string(),
            m[4].parse().unwrap_or(0),
            m[5].parse().unwrap_or(0),
        );
        if let Some(from) = m.get(1) {
            let shared = by
                .iter()
                .rposition(|b| b == from.as_str())
                .map_or(0, |k| k + 1);
            let head: Vec<Pos> = chains
                .last()
                .map(|c| c[..shared.min(c.len())].to_vec())
                .unwrap_or_default();
            by.truncate(head.len());
            chains.push(head);
        } else if chains.is_empty() {
            chains.push(Vec::new());
        }
        by.push(m[2].to_string());
        if let Some(chain) = chains.last_mut() {
            chain.push(at);
        }
    }
    chains
}

/// The parts of an occurrence's context: the leading `[..]` tags, the details, and the source
/// line and text the generator recorded last.
struct Ctx<'a> {
    tags: &'a str,
    details: &'a str,
    line: Option<&'a str>,
    code: Option<&'a str>,
}

/// A key segment of a TOML document: where it starts (1-based line, 0-based char column; a
/// quoted key at its opening quote), the full path of keys it ends (table header and dotted
/// prefix included), and, for the last key of a key/value pair, its value if a string.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TomlKey {
    line: usize,
    col: usize,
    path: Vec<String>,
    value: Option<String>,
}

/// Enough of a TOML lexer to know comments, strings, table headers and keys.
struct Toml {
    s: Vec<char>,
    i: usize,
    line: usize,
    col: usize,
    keys: Vec<TomlKey>,
}

/// A `use` or `extern crate` item, in a source with comments and literals blanked.
static USE_ITEM: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new(r"(?s)\b(?:use|extern\s+crate)\s[^;]*;").unwrap());

/// How a variable, read at an index of `code`, is bound.
enum Bound {
    /// By a statement or pattern of the function at lines `first..=last`, from `init` (a
    /// `let`'s initializer, an `if let`'s or `while let`'s scrutinee, a `for`'s iterator, a
    /// `match`'s scrutinee for an arm's pattern, a macro's invocation), which starts at `at`.
    Let {
        first: usize,
        last: usize,
        init: String,
        at: usize,
    },
    /// A parameter of the function `fun`.
    Param { fun: String },
    /// A closure's parameter: not followed.
    ClosureParam,
    /// A static or const of the file, at lines `start..=end`.
    Item { start: usize, end: usize },
}

/// The item a context says an occurrence is in (`in t1::xchacha`, `in <A as T>::f::{closure#0}`,
/// `in r1::Jar::<J>::seal`): its name, and the type and trait of the impl block it is a
/// method of (`A`, `T`), when its path names them.
struct InItem {
    name: String,
    self_ty: Option<String>,
    /// the type whole, as `norm_path` writes it
    self_full: Option<String>,
    trait_name: Option<String>,
}

/// How a name is bound in a function's body: by a `let` (or a macro whose expansion lets it),
/// an `if let` / `while let`, a `for`, a `match` arm, a closure's parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BindKind {
    Let,
    Cond,
    For,
    Arm,
    Closure,
    Macro,
}

/// A binding of a name in a function's body (indexes in `Source::code`).
#[derive(Clone, Debug)]
struct Bind {
    name: String,
    kind: BindKind,
    /// the statement or header that binds it (a `let` to its `;`, a `match` to the arm's `=>`)
    stmt: (usize, usize),
    /// its pattern (a closure's parameters)
    pat: (usize, usize),
    /// its initializer, scrutinee or iterator
    init: Option<(usize, usize)>,
    /// where the name is visible: after the `let`'s `;` to the end of its block, the block of an
    /// `if let` or `for`, an arm's expression, a closure's body
    scope: (usize, usize),
}

/// A function's bindings, its parameters' names (`self` for a method's receiver) and its body.
#[derive(Debug, Default)]
struct FnScope {
    binds: Vec<Bind>,
    params: Vec<String>,
    body: (usize, usize),
    /// its blocks, and the bodies of its loops (`for`, `while`, `loop`)
    blocks: Vec<(usize, usize)>,
    loops: Vec<(usize, usize)>,
}

/// What a name read at `at` (an index in `code`) is.
enum Found {
    /// bound in the function around it (the nearest binding whose scope holds it)
    Bind(Bind),
    /// a parameter of the function around it, by the function's name
    Param(String),
    /// a static or const (by its index in `items`): the function's own first
    Item(usize),
}

/// A function's signature as written: its type parameters, its parameters (pattern, type; a
/// method's receiver as `self`, of type `Self`) and its return type.
struct FnSig {
    generics: Vec<String>,
    params: Vec<(String, String)>,
    ret: Option<String>,
}

/// What `names_read` has followed: spans, and bindings with the field read of them.
type Seen = HashSet<(usize, usize, String)>;

/// What some code reads, followed (`names_read`).
#[derive(Default, Debug)]
struct Reads {
    /// the upper-case names written (an import alias as its item's), in the code and in what
    /// it reads
    names: BTreeSet<String>,
    /// it reads a value from elsewhere: a parameter of the function, a closure's
    open: bool,
    /// it reads a constant of another file or crate, which is no descriptor of the knowledge
    /// base, whose initializer was not read (`Files::resolve_foreign` reads those of the build's
    /// packages)
    foreign: bool,
    /// those constants: the path written before the name (or the import's), the name, and the
    /// field read of it (`dep::TABLE[i].h`)
    foreign_items: Vec<(Vec<String>, String, Option<String>)>,
    /// the type names written (`Ed25519KeyPair`)
    types: BTreeSet<String>,
    /// those not written as one of the package's own types (`reads::own_type`): the ones
    /// another crate may define
    foreign_types: BTreeSet<String>,
    /// a variable it reads was lent whole as `&mut` to a call whose stores are not read
    /// (`mem::swap`): what its binding names may have been replaced
    replaced: bool,
    /// a variable it reads was lent as `&mut` to another crate's function, which may write it
    lent: bool,
    /// it reads a field of a variable or static (`v[0].h`): a value of the field's type, which a
    /// `type-join` member may be, wherever the program stores it
    fields: bool,
    /// (an input) a store through another binding that points to the variable read, on every
    /// way to the read (`let r = &mut a; *r = v;`), replaces what it held: for a claim that the
    /// values found are all (no unknown beside them). Otherwise such a store may or may not be
    /// the one that reaches the read: both are read.
    strict: bool,
    /// (an input) the claim's members are elements of a container, possible (`member:
    /// container, possible`): one container's elements are one place (R4.3), so a store into an
    /// element (`v[0] = x`) does not replace what the container's other stores and its literal
    /// put there
    smashed: bool,
    /// (an input) the type arguments of the generic function's instance the code is in (`T` ->
    /// `ilib::CFast` in `hash_c::<ilib::CFast>`)
    inst: Vec<(String, String)>,
    /// the associated items of those types it reads (`T::ALG`: `(ilib::CFast, ALG)`), which
    /// `Files::resolve_assoc` reads: the type's impl's, or the trait's default
    assoc: Vec<(String, String)>,
}

/// A store through another binding that may point to a variable read (`pointer_stores`).
struct PtrStore {
    /// where the store's statement starts, and the value it stores
    at: usize,
    value: (usize, usize),
    /// the place of the variable it writes (`a`, `s1.alg`)
    place: String,
    /// the pointer points there on every way: a `let` of the borrow itself, of a struct or tuple
    /// literal holding it, of a reborrow or copy of one that does, the result of the file's
    /// function or method returning it; not one bound by a pattern, a loop, a condition
    definite: bool,
}

/// Methods of the standard library's containers that put their arguments in them.
const CONTAINER_STORES: &[&str] = &[
    "push",
    "push_back",
    "push_front",
    "insert",
    "replace",
    "get_or_insert",
];

/// A token of a macro's matcher or invocation.
#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Word(String),
    Punct(char),
    Lit(String),
    Group(char, Vec<Tok>),
}

/// The metavariables a rule's matcher binds, and the tokens each binds.
type Metavars = Vec<(String, Vec<Tok>)>;

/// An element of a macro rule's matcher.
#[derive(Clone, Debug)]
enum El {
    Lit(Tok),
    /// `$name:fragment`
    Var(String, String),
    Group(char, Vec<El>),
    /// `$( .. ) sep? op`: the elements repeated, the separator, and `*`, `+` or `?`
    Rep(Vec<El>, Option<Tok>, char),
}

/// A rule of a `macro_rules!`: its matcher (None when not read) and its transcriber's extent in
/// `code`, inside its brackets.
struct Rule {
    matcher: Option<Vec<El>>,
    body: (usize, usize),
}

thread_local! {
    /// Set by a check that could tell its position only within a range of identical candidates:
    /// invocations of one macro that make the same item as far as the context says.
    static RANGED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The facts of the occurrence being checked that its text does not show (`unshown`).
    static UNSHOWN: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A fact the context states that the source text does not show: where the value of a function
/// pointer comes from, what type a receiver is, which descriptor an argument carries, when the
/// code between is more than the text read here follows (a field a constructor sets, a macro
/// of another file, a type alias elsewhere). The compiler's record says it and the text
/// neither confirms nor contradicts it: the position is verified, the fact is counted and
/// printed as not shown, and it is no mismatch. What the text does show is checked as before:
/// the position names what the context says, and so does every position the context cites.
pub(super) fn unshown(what: String) {
    UNSHOWN.with(|u| {
        let mut u = u.borrow_mut();
        if !u.contains(&what) {
            u.push(what);
        }
    });
}

/// The facts not shown since the last call.
fn take_unshown() -> Vec<String> {
    UNSHOWN.with(|u| std::mem::take(&mut *u.borrow_mut()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_and_their_names() {
        let src = Source::new(
            "impl<T: AsRef<[u8]>> Sealer<T> {\n    fn seal(&self) -> impl Fn() -> u8 {\n        || 1\n    }\n}\nimpl TryFrom<&PrivateKeyDer<'_>> for KeyPair {\n    fn try_from(k: &PrivateKeyDer) -> Self { todo!() }\n}\nstatic S: &'static str = \"fn x() {\";\nmacro_rules! m {\n    () => { fn inner() {} };\n}\n",
            true,
            false,
        );
        let at = |l, c| {
            src.enclosing((l, c), &[ItemKind::Fn, ItemKind::Static])
                .map(|i| i.name.clone())
        };
        assert_eq!(at(3, 8).as_deref(), Some("seal"));
        assert_eq!(at(7, 45).as_deref(), Some("try_from"));
        assert_eq!(at(9, 30).as_deref(), Some("S"));
        let imp = src.enclosing((3, 8), &[ItemKind::Impl]).unwrap();
        assert_eq!(imp.name, "Sealer");
        let tf = src.enclosing((7, 45), &[ItemKind::Impl]).unwrap();
        assert_eq!(
            (tf.name.as_str(), tf.trait_name.as_deref()),
            ("KeyPair", Some("TryFrom<&PrivateKeyDer>"))
        );
        assert!(src.enclosing((11, 12), &[ItemKind::Macro]).is_some());
        // a `where` clause on its own line (hpke's `impl<D> LabeledExpand for Hkdf<D>`)
        let w = Source::new(
            "impl<D> Expand for Hkdf<D>\nwhere\n    D: BlockSizeUser,\n{\n    fn f() {}\n}\n",
            true,
            false,
        );
        let imp = w.enclosing((5, 8), &[ItemKind::Impl]).unwrap();
        assert_eq!(
            (imp.name.as_str(), imp.trait_name.as_deref()),
            ("Hkdf", Some("Expand"))
        );
        assert!(src.enclosing((9, 30), &[ItemKind::Macro]).is_none());
    }

    #[test]
    fn the_item_a_context_names() {
        let i = in_item("<rcgen::KeyPair as core::convert::TryFrom<&rustls_pki_types::PrivateKeyDer<'_>>>::try_from").unwrap();
        assert_eq!(i.name, "try_from");
        assert_eq!(i.self_ty.as_deref(), Some("KeyPair"));
        assert_eq!(i.trait_name.as_deref(), Some("TryFrom<&PrivateKeyDer>"));
        let i = in_item("r1::Jar::<J>::seal::{closure#0}").unwrap();
        assert_eq!(
            (i.name.as_str(), i.self_ty.as_deref()),
            ("seal", Some("Jar"))
        );
        let i = in_item("v4_public::<impl rusty_paseto::core::Paseto<'_, V4, Public>>::try_sign")
            .unwrap();
        assert_eq!(
            (i.name.as_str(), i.self_ty.as_deref()),
            ("try_sign", Some("Paseto"))
        );
        let i = in_item("t1::xchacha").unwrap();
        assert_eq!((i.name.as_str(), i.self_ty), ("xchacha", None));
    }

    fn code_at(src: &str, needle: &str) -> bool {
        let (code, _) = lex(src);
        let line = src.lines().position(|l| l.contains(needle)).unwrap();
        let byte = src.lines().nth(line).unwrap().find(needle).unwrap();
        let col = src.lines().nth(line).unwrap()[..byte].chars().count();
        code[line][col] == Class::Code
    }

    #[test]
    fn lexer_classifies_literals_and_comments() {
        let src = "fn main() { let q = '\\''; let A = 1; let r = '\"'; let B = 2;\n let s = \"x\\\" C\"; let D = 3; let t = r#\"E\"# ; let F = 4;\n let l: &'static str = \"z\"; let G = 5; /* c /* n */ H */ let I = 6; let u = b'\\\\'; let J = 7; // K\n}";
        assert!(code_at(src, "A ="));
        assert!(code_at(src, "B ="));
        assert!(!code_at(src, "C\""));
        assert!(code_at(src, "D ="));
        assert!(!code_at(src, "E\""));
        assert!(code_at(src, "F ="));
        assert!(code_at(src, "G ="));
        assert!(!code_at(src, "H */"));
        assert!(code_at(src, "I ="));
        assert!(code_at(src, "J ="));
        assert!(!code_at(src, "K"));
    }

    fn generics_of(at: &str) -> Vec<String> {
        let s: Vec<char> = at.chars().collect();
        path_and_generics(&s, &classify(at)).unwrap().2
    }

    #[test]
    fn a_pointer_calls_callee() {
        let c = |t: &str| {
            let s: Vec<char> = t.chars().collect();
            pointer_callee(&s, &classify(t)).map(|c| (c.root, c.path_end, c.ends))
        };
        assert_eq!(c("f(a)"), Some(("f".into(), Some(1), vec![1])));
        assert_eq!(
            c("Self::TABLE[0](a, b)"),
            Some(("TABLE".into(), Some(11), vec![14]))
        );
        // (each group of arguments after the path may be the call's own)
        assert_eq!(
            c("get::<u8>()(a)"),
            Some(("get".into(), Some(9), vec![9, 11]))
        );
        assert_eq!(
            c("(self.f)(a)").map(|c| (c.0, c.1)),
            Some(("self".into(), None))
        );
        assert_eq!(c("FNS[IX[0]](a)").map(|c| c.2), Some(vec![10]));
        assert_eq!(c("f\n    (a)").map(|c| c.2), Some(vec![1]));
        assert_eq!(c("f /* the pointer */ (a)").map(|c| c.2), Some(vec![1]));
        assert_eq!(c("x + 1").map(|c| c.2), None);
        assert_eq!(c("1(a)").map(|c| c.2), None);
    }

    #[test]
    fn the_crate_a_symbol_starts_in() {
        assert_eq!(first_crate("sha2::Sha256::new"), "sha2");
        assert_eq!(first_crate("<t14::S384 as t14::Scheme>::ALG"), "t14");
        assert_eq!(
            first_crate("<&mut aes::Aes128 as cipher::BlockEncrypt>::f"),
            "aes"
        );
        assert_eq!(
            first_crate("<D as digest::digest::Digest>::update"),
            "digest"
        );
        let object = "<(dyn rustls::crypto::cipher::MessageEncrypter + 'static)>::invalid";
        assert_eq!(first_crate(object), "rustls");
        assert_eq!(
            first_crate("<dyn digest::DynDigest as Clone>::clone"),
            "digest"
        );
    }

    #[test]
    fn a_long_line_is_carried_around_the_position() {
        // as the generator writes it (`rcbom_facts::site_line`, by the byte of the position)
        let half = "let a = f(1); ".repeat(400);
        let line = format!("{half}é = g(\"é\"); {half}");
        assert!(line.len() > WHOLE_LINE);
        for col in [
            0,
            7,
            200,
            5599,
            5600,
            5601,
            5607,
            9000,
            line.chars().count(),
        ] {
            let byte = line.char_indices().nth(col).map_or(line.len(), |c| c.0);
            assert_eq!(
                carried_line(&line, col),
                rcbom_facts::site_line(&line, byte)
            );
        }
        assert_ne!(carried_line(&line, 200), carried_line(&line, 201));
        assert!(carried_line(&line, 5600).is_some_and(|l| l.len() < 400));
        let short = "    let a = f(1);  ";
        assert_eq!(carried_line(short, 4).as_deref(), Some("let a = f(1);"));
        assert_eq!(carried_line(short, 4), rcbom_facts::site_line(short, 4));
        assert_eq!(carried_line("   ", 0), None);
    }

    #[test]
    fn an_item_holds_the_file_it_includes() {
        let src = Source::new(
            "fn table() -> T {\n    include!(\"table.rs\")\n}\n// include!(\"note.rs\")\nfn made() -> T {\n    include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"))\n}\nfn text() -> &'static str {\n    \"include!(\\\"lit.rs\\\")\"\n}\n",
            true,
            false,
        );
        let here = Path::new("/p/src/main.rs");
        let whole = ((1, 0), (10, 1));
        let holds = |a, b, other: &str| witness::includes(&src, here, a, b, Path::new(other));
        assert!(holds((1, 0), (3, 1), "/p/src/table.rs"));
        assert!(holds((1, 0), (3, 1), "/p/src/./table.rs"));
        assert!(!holds((1, 0), (3, 1), "/p/table.rs"));
        assert!(!holds((1, 0), (3, 1), "/p/src/other.rs"));
        // not in the item: the next one's; not code: a comment's, a literal's
        assert!(!holds((5, 0), (7, 1), "/p/src/table.rs"));
        assert!(!holds(whole.0, whole.1, "/p/src/note.rs"));
        assert!(!holds(whole.0, whole.1, "/p/src/lit.rs"));
        // a path built of parts: the file's ends as the last part does
        assert!(holds((5, 0), (7, 1), "/p/target/build/p-1a2b/out/gen.rs"));
        assert!(!holds(
            (5, 0),
            (7, 1),
            "/p/target/build/p-1a2b/out/regen.rs"
        ));
        assert!(!holds((1, 0), (3, 1), "/p/target/build/p-1a2b/out/gen.rs"));
    }

    #[test]
    fn a_path_called_with_no_argument_has_no_object() {
        let src = Source::new(
            "fn f(h: &mut dyn Enc) {\n    let a = <dyn Enc>::invalid();\n    let b = <dyn Enc>::wrap(h);\n    h.reset();\n    let c = made ::<u8> ( );\n    (h.run)();\n    let d = Enc::name;\n}\n",
            true,
            false,
        );
        let at = |needle: &str| {
            let (l, c) = src
                .lines
                .iter()
                .enumerate()
                .find_map(|(l, text)| text.find(needle).map(|c| (l + 1, c)))
                .unwrap();
            src.idx((l, c))
        };
        assert!(call_of_no_value(&src, at("<dyn Enc>::invalid")));
        assert!(call_of_no_value(&src, at("made")));
        // an argument may be the object; a method's receiver is
        assert!(!call_of_no_value(&src, at("<dyn Enc>::wrap")));
        assert!(!call_of_no_value(&src, at("reset")));
        // not a path and its arguments: a call through a field, a function named as a value
        assert!(!call_of_no_value(&src, at("(h.run)")));
        assert!(!call_of_no_value(&src, at("Enc::name")));
    }

    #[test]
    fn a_path_as_it_may_be_written() {
        let m = written_path("mac::free_fn", r"\s*!");
        assert!(m.is_match("mac::free_fn!(a)"));
        assert!(m.is_match("mac::\n    free_fn!(a)"));
        assert!(m.is_match("mac::r#free_fn ! (a)"));
        assert!(m.is_match("::mac::free_fn!(a)"));
        assert!(!m.is_match("mac::free_fn2!(a)"));
        let d = written_path("Sum", r"\b");
        assert!(d.is_match("::pm::Sum)]"));
        assert!(d.is_match("Sum, Clone)]"));
        assert!(!d.is_match("Summary)]"));
    }

    #[test]
    fn a_dependency_renamed_in_any_form() {
        let dir = std::env::temp_dir().join(format!("rcbom-renamed-{}", std::process::id()));
        let member = dir.join("member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"member\"]\n[workspace.dependencies]\nshax = { package = \"sha2\", version = \"0.10\" }\n",
        )
        .unwrap();
        std::fs::write(
            member.join("Cargo.toml"),
            "[package]\nname = \"m\"\n[dependencies]\ninline = { package = \"md-5\", version = \"0.10\" }\nshax = { workspace = true }\nplain = \"1\"\n[dependencies.algs]\npackage = \"picklib\"\npath = \"../picklib\"\n",
        )
        .unwrap();
        assert_eq!(renamed_dep(&member, "inline").as_deref(), Some("md_5"));
        assert_eq!(renamed_dep(&member, "algs").as_deref(), Some("picklib"));
        assert_eq!(renamed_dep(&member, "shax").as_deref(), Some("sha2"));
        assert_eq!(renamed_dep(&member, "plain"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn paths() {
        assert_eq!(
            path_at("Hmac::<Sha256>::new_from_slice(k)").unwrap().1,
            "new_from_slice"
        );
        assert_eq!(
            path_at("<Hmac<Sha256> as Mac>::new_from_slice(k)")
                .unwrap()
                .1,
            "new_from_slice"
        );
        assert_eq!(path_at("seal::<Aes256Gcm>(&k)").unwrap().1, "seal");
        assert_eq!(
            path_at("Vec::<u8>::new(); let h = Hmac::<Sha256>::new_from_slice(k)")
                .unwrap()
                .1,
            "new"
        );
        assert_eq!(
            path_at("ring::digest::SHA256.output_len()").unwrap().1,
            "SHA256"
        );
        assert_eq!(
            path_at("Foo::<[u8; 32], fn() -> u8>::bar()").unwrap().1,
            "bar"
        );
        assert_eq!(
            path_at("Hmac::<\n        Sha256,\n    >::new_from_slice(b)")
                .unwrap()
                .1,
            "new_from_slice"
        );
        assert_eq!(
            path_at("<sha2::Sha512 as Digest>\n        ::digest(b)")
                .unwrap()
                .1,
            "digest"
        );
        assert_eq!(
            path_at("hash(b);\n}\nfn x() { a::digest() }").unwrap().1,
            "hash"
        );
        assert_eq!(generics_of("Hmac::<sha2::Sha256>::new(k)"), vec!["sha2"]);
        assert_eq!(generics_of("SimpleHkdfExtract::<Kdf>::new(s)"), vec!["Kdf"]);
        assert_eq!(generics_of("Foo::<'static, [u8; 32]>::new(s)"), vec!["u8"]);
        // a crate named from the root
        assert_eq!(
            path_at("::sha2::Sha256::digest(d)").unwrap(),
            (vec!["sha2".into(), "Sha256".into()], "digest".into())
        );
    }

    #[test]
    fn raw_identifiers_are_read_without_their_prefix() {
        assert_eq!(path_at("Sha256::r#digest(b\"r\")").unwrap().1, "digest");
        assert_eq!(path_at("r#digest(b)").unwrap().1, "digest");
        assert_eq!(generics_of("Hmac::<r#Sha256>::new(k)"), vec!["Sha256"]);
        // `#digest` (a shifted position) is no path
        assert!(path_at("#digest(b)").is_none());
    }

    #[test]
    fn comments_between_path_segments_are_skipped() {
        assert_eq!(
            path_at("sha2::Sha256 // first\n        ::digest(d);")
                .unwrap()
                .1,
            "digest"
        );
        assert_eq!(
            path_at("sha2::/* the type */Sha256::digest(d)").unwrap().1,
            "digest"
        );
        // a comment in the generic arguments names no type
        assert_eq!(
            generics_of("Hmac::<Sha256 /* not Sha1 */>::new(k)"),
            vec!["Sha256"]
        );
        // a literal is not skipped: the path ends before it
        assert_eq!(
            path_at("sha2::Sha256 \"x\" ::digest(d)").unwrap().1,
            "Sha256"
        );
    }

    fn col(src: &Source, line: usize, needle: &str) -> usize {
        let l = &src.lines[line - 1];
        l[..l.find(needle).unwrap()].chars().count()
    }

    #[test]
    fn a_token_may_follow_a_single_colon_not_a_path_separator() {
        let src = Source::new(
            "let w = W { n:Sha256::digest(data).len() };\nlet h = sha2::Sha256::digest(d);\nlet g = sha2::\n    Sha256::digest(d);\nlet r = Sha256::r#digest(d);\nlet c = sha2:: /* c */ Sha256::digest(d);",
            true,
            false,
        );
        assert!(token_start(&src, 1, col(&src, 1, "Sha256")));
        assert!(token_start(&src, 2, col(&src, 2, "sha2")));
        assert!(!token_start(&src, 2, col(&src, 2, "Sha256")));
        assert!(!token_start(&src, 2, col(&src, 2, "digest")));
        assert!(!token_start(&src, 2, col(&src, 2, "ha2")));
        // after `::` on the line before, or after a comment
        assert!(!token_start(&src, 4, col(&src, 4, "Sha256")));
        assert!(!token_start(&src, 6, col(&src, 6, "Sha256")));
        // the identifier of `r#digest` is not a token of its own
        assert!(!token_start(&src, 5, col(&src, 5, "digest")));
        assert!(token_start(&src, 5, col(&src, 5, "Sha256")));
    }

    #[test]
    fn tags_are_read_from_the_head_of_the_context_only() {
        let c = split_context(
            "[reachable] [call] in p3::comment; use: digest; line: `let d = Sha256::digest(data); // see [derive Foo] and [macro bar!]`; code: `Sha256::digest`",
        );
        assert_eq!(c.tags, "[reachable] [call] ");
        assert!(!re!(r"\[macro ([\w:]+!)\]").is_match(c.tags));
        assert!(!re!(r"\[derive ([\w:]+)\]").is_match(c.tags));
        assert_eq!(c.details, "[reachable] [call] in p3::comment; use: digest");
        assert_eq!(
            c.line,
            Some("let d = Sha256::digest(data); // see [derive Foo] and [macro bar!]")
        );
        assert_eq!(c.code, Some("Sha256::digest"));
        let c = split_context(
            "[present] [call] [macro sha2::m!] in x; part of SHA-256; line: `m!(a); // ; part of MD5`",
        );
        assert_eq!(c.tags, "[present] [call] [macro sha2::m!] ");
        assert_eq!(
            &re!(r"; part of ([^\s;(]+)").captures(c.details).unwrap()[1],
            "SHA-256"
        );
        assert_eq!(c.code, None);
    }

    #[test]
    fn crlf_lines_compare_without_the_carriage_return() {
        let lock = "[[package]]\r\nname = \"sha2\"\r\nversion = \"0.10.9\"\r\n";
        let src = Source::new(lock, false, false);
        assert_eq!(src.lines[1], "name = \"sha2\"");
        let ctx = "[manifest] locked sha2 0.10.9; reached via p -> sha2";
        let c = "pkg:cargo/sha2@0.10.9";
        assert_eq!(check_lock(&src.lines, 2, 0, "sha2", ctx, c), Ok(()));
        assert!(check_lock(&src.lines, 2, 1, "sha2", ctx, c).is_err());
        assert!(check_lock(&src.lines, 3, 0, "sha2", ctx, c).is_err());
        assert!(
            check_lock(
                &src.lines,
                2,
                0,
                "sha2",
                "[manifest] locked sha2 0.11.0; x",
                c
            )
            .is_err()
        );
        assert!(check_lock(&src.lines, 2, 0, "sha2", "[manifest] something", c).is_err());
        // the evidence of another version of the package, or of another package
        assert!(check_lock(&src.lines, 2, 0, "sha2", ctx, "pkg:cargo/sha2@0.11.0").is_err());
        assert!(check_lock(&src.lines, 2, 0, "sha2", ctx, "pkg:cargo/sha1@0.10.6").is_err());
        let rs = Source::new(
            "use sha2::Sha256;\r\nfn f() { Sha256::digest(b) }\r\n",
            true,
            false,
        );
        assert_eq!(rs.lines[1], "fn f() { Sha256::digest(b) }");
        assert_eq!(rs.class[1].len(), rs.lines[1].chars().count());
        let toml = Source::new(
            "[package]\r\nname = \"p\"\r\n[dependencies]\r\nsha2 = \"0.10\"\r\n",
            false,
            true,
        );
        assert_eq!(
            check_toml(
                &toml.toml,
                &toml.lines[3],
                4,
                0,
                "sha2",
                "[manifest] declared by p (dependencies)",
                "pkg:cargo/sha2@0.10.9"
            ),
            Ok(())
        );
    }

    const MANIFEST: &str = r#"[package]
name = "t4"
version = "0.1.0"
links = "native"

# sha1 is mentioned in this comment
[dependencies]
hashing = { package = "sha2", version = "0.10" }
md5.version = "0.7"
"sha1" = "0.10"
x = """
[dev-dependencies]
ring = 1
"""

[dependencies.hmac]
version = "0.12"

[ target . 'cfg(target_os="linux")' . dependencies ]
blake3 = "1"

[dev-dependencies]
hmac = "0.12"

[build-dependencies]
md5 = "0.7"

[workspace.dependencies]
ring = "0.17"
"#;

    /// The package each key of MANIFEST declares, as the CBOM names it.
    fn component(symbol: &str) -> &'static str {
        match symbol {
            "hashing" => "pkg:cargo/sha2@0.10.9",
            "md5" => "pkg:cargo/md5@0.7.0",
            "sha1" => "pkg:cargo/sha1@0.10.6",
            "hmac" => "pkg:cargo/hmac@0.12.1",
            "blake3" => "pkg:cargo/blake3@1.8.5",
            "ring" => "pkg:cargo/ring@0.17.14",
            "links" => "pkg:cargo/t4@0.1.0",
            _ => "pkg:cargo/other@1.0.0",
        }
    }

    fn toml_check(line: usize, col: usize, symbol: &str, ctx: &str) -> Result<(), String> {
        toml_check_of(line, col, symbol, ctx, component(symbol))
    }

    fn toml_check_of(
        line: usize,
        col: usize,
        symbol: &str,
        ctx: &str,
        component: &str,
    ) -> Result<(), String> {
        let src = Source::new(MANIFEST, false, true);
        check_toml(
            &src.toml,
            &src.lines[line - 1],
            line,
            col,
            symbol,
            ctx,
            component,
        )
    }

    #[test]
    fn manifest_keys_are_read_with_their_tables() {
        let dep = "[manifest] declared by t4 (dependencies)";
        let dev = "[manifest] declared by t4 (dev-dependencies)";
        let build = "[manifest] declared by t4 (build-dependencies); default-features = false";
        // every form the generator cites
        assert_eq!(toml_check(8, 0, "hashing", dep), Ok(()));
        assert_eq!(toml_check(9, 0, "md5", dep), Ok(()));
        assert_eq!(toml_check(10, 0, "sha1", dep), Ok(()));
        assert_eq!(toml_check(16, 14, "hmac", dep), Ok(()));
        assert_eq!(toml_check(20, 0, "blake3", dep), Ok(()));
        assert_eq!(toml_check(23, 0, "hmac", dev), Ok(()));
        assert_eq!(toml_check(26, 0, "md5", build), Ok(()));
        // a quoted key at its opening quote only
        assert!(toml_check(10, 1, "sha1", dep).is_err());
        // a comment, a multi-line string, a value, keys inside a dependency's table
        assert!(toml_check(6, 2, "sha1", dep).is_err());
        assert!(toml_check(12, 0, "dev-dependencies", dep).is_err());
        assert!(toml_check(13, 0, "ring", dev).is_err());
        assert!(toml_check(8, 22, "sha2", dep).is_err());
        assert!(toml_check(8, 12, "package", dep).is_err());
        assert!(toml_check(9, 4, "version", dep).is_err());
        // positions swapped between tables
        assert!(toml_check(23, 0, "hmac", dep).is_err());
        assert!(toml_check(16, 14, "hmac", dev).is_err());
        assert!(toml_check(26, 0, "md5", dep).is_err());
        assert!(toml_check(9, 0, "md5", build).is_err());
        // [workspace.dependencies] is not where a member declares a dependency
        assert!(toml_check(29, 0, "ring", dep).is_err());
        // another package's manifest
        assert!(toml_check(8, 0, "hashing", "[manifest] declared by t5 (dependencies)").is_err());
        // links
        let links =
            "[manifest] native library `native`; code behind the FFI boundary is not analysed";
        assert_eq!(toml_check(4, 0, "links", links), Ok(()));
        assert!(toml_check(4, 0, "links", "[manifest] native library `other`; x").is_err());
        assert!(toml_check(4, 0, "links", "[manifest] unheard of").is_err());
        assert!(toml_check_of(4, 0, "links", links, "pkg:cargo/ring@0.17.14").is_err());
        // a key declaring another package, or a version the requirement excludes
        assert!(toml_check_of(10, 0, "sha1", dep, "pkg:cargo/ring@0.17.14").is_err());
        assert!(toml_check_of(8, 0, "hashing", dep, "pkg:cargo/sha2@0.11.0").is_err());
        assert!(toml_check_of(16, 14, "hmac", dep, "pkg:cargo/hmac@0.13.0").is_err());
        assert!(toml_check_of(9, 0, "md5", dep, "pkg:cargo/md5@0.8.0").is_err());
        // a root dotted key into the table
        let root = Source::new(
            "dependencies.zeta = \"1\"\n[package]\nname = \"t4\"\n",
            false,
            true,
        );
        assert_eq!(
            check_toml(
                &root.toml,
                &root.lines[0],
                1,
                13,
                "zeta",
                dep,
                "pkg:cargo/zeta@1.2.0"
            ),
            Ok(())
        );
    }

    #[test]
    fn merged_parents_are_strictly_more_specific_names() {
        assert!(extends("Argon2id-19456-2-1", "Argon2", Some("Argon2")));
        assert!(extends(
            "PBKDF2-SHA-256-1000-32",
            "PBKDF2-SHA-256",
            Some("PBKDF2")
        ));
        assert!(!extends("SHA-256", "SHA-256", Some("SHA-2")));
        assert!(!extends("SHA-2560", "SHA-256", Some("SHA-2")));
        assert!(!extends("Argon2id-19456-2-1", "Argon2", Some("Argon")));
        assert!(!extends("SHA-512", "SHA-256", Some("SHA-2")));
    }

    #[test]
    fn imports_of_one_name_from_several_crates() {
        let src = Source::new(
            "use sha2::Digest;\n#[cfg(feature = \"legacy\")]\nuse sha1::Sha1 as Hasher;\n#[cfg(not(feature = \"legacy\"))]\nuse sha2::Sha256 as Hasher;\nuse aes_gcm::{aead::{KeyInit, Aead as A}, Aes256Gcm, self as gcm};\nuse crate::local::Thing;\nextern crate ring as r;\nuse other::*;\nfn f<D: Digest, const N: usize>() {}\nstruct Wrapper;",
            true,
            false,
        );
        let roots =
            |n: &str| import_roots(&src.binds, n).map(|r| r.into_iter().collect::<Vec<_>>());
        assert_eq!(roots("Hasher"), Some(vec!["sha1".into(), "sha2".into()]));
        assert_eq!(roots("Aes256Gcm"), Some(vec!["aes_gcm".into()]));
        assert_eq!(roots("KeyInit"), Some(vec!["aes_gcm".into()]));
        assert_eq!(roots("A"), Some(vec!["aes_gcm".into()]));
        assert_eq!(roots("gcm"), Some(vec!["aes_gcm".into()]));
        assert_eq!(roots("r"), Some(vec!["ring".into()]));
        assert_eq!(roots("Thing"), None);
        // not imported: the crate of that name, if any
        assert_eq!(roots("sha2"), Some(vec!["sha2".into()]));
        let renamed = |ident: &str| {
            src.binds
                .iter()
                .filter(|b| b.path.last().is_some_and(|l| l == ident) && b.name != ident)
                .map(|b| b.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(renamed("Sha256"), vec!["Hasher"]);
        assert_eq!(renamed("Aead"), vec!["A"]);
        for local in ["D", "N", "Wrapper"] {
            assert!(src.locals.contains(local), "{local}");
        }
        assert!(!src.locals.contains("Hasher"));
    }

    /// The first line of the binding of `name` read where `at` is written (0 for a parameter).
    fn bound_line(src: &Source, at: &str, name: &str) -> Option<usize> {
        let l = src.lines.iter().position(|l| l.contains(at))? + 1;
        let c = src.lines[l - 1].find(at)?;
        match binding(src, src.idx((l, c)), name)? {
            Bound::Let { first, .. } => Some(first),
            Bound::Param { .. } => Some(0),
            _ => None,
        }
    }

    #[test]
    fn bindings_are_read_in_their_scope() {
        let src = Source::new(
            "fn main() {\n    let h = a;\n    {\n        let h = b;\n        h(1); // in\n    }\n    h(2); // out\n    fn inner() {\n        let g = c;\n        g(3); // inner\n    }\n    let g = d;\n    g(4); // outer g\n    let f = e;\n    let f = f;\n    f(5); // copy\n    let k = |x: u8| x;\n    k(6); // closure\n}\n",
            true,
            false,
        );
        assert_eq!(bound_line(&src, "h(1)", "h"), Some(4));
        assert_eq!(bound_line(&src, "h(2)", "h"), Some(2));
        assert_eq!(bound_line(&src, "g(3)", "g"), Some(9));
        assert_eq!(bound_line(&src, "g(4)", "g"), Some(12));
        assert_eq!(bound_line(&src, "f(5)", "f"), Some(15));
        // the self-copy's own value: the `f` before it
        let l15 = src.lines[14].find("= f").unwrap() + 2;
        assert_eq!(
            match binding(&src, src.idx((15, l15)), "f") {
                Some(Bound::Let { first, .. }) => Some(first),
                _ => None,
            },
            Some(14)
        );
        // a closure's parameter is visible in its body only
        let x = src.lines[16].rfind('x').unwrap();
        assert!(matches!(
            binding(&src, src.idx((17, x)), "x"),
            Some(Bound::ClosureParam)
        ));
        assert!(binding(&src, src.idx((18, 4)), "x").is_none());
    }

    #[test]
    fn a_macro_invocation_matches_its_first_rule() {
        let src = Source::new(
            "macro_rules! sel {\n    ($m:ident, 256) => { mod $m { fn a() {} } };\n    ($m:ident, 384) => { mod $m { fn b() {} } };\n}\nmacro_rules! semi {\n    ($f:ident; $alg:ident) => { fn $f() { x::$alg } };\n}\nsel!(gamma, 384);\nsemi!(s1; SHA512);\n",
            true,
            false,
        );
        let m = src.items.iter().find(|i| i.name == "sel").unwrap();
        let (_, args) = invocation_args(&src, (8, 0)).unwrap();
        let (r, binds) = rule_for(&src, m, &args).unwrap();
        assert_eq!(src.pos(r.body.0).0, 3);
        assert_eq!(binds[0].0, "m");
        let m = src.items.iter().find(|i| i.name == "semi").unwrap();
        let (_, args) = invocation_args(&src, (9, 0)).unwrap();
        let (_, binds) = rule_for(&src, m, &args).unwrap();
        assert_eq!(
            binds
                .iter()
                .map(|(n, t)| format!("{n}={}", toks_text(t)))
                .collect::<Vec<_>>(),
            ["f=s1", "alg=SHA512"]
        );
        assert!(
            expansion(&src, (9, 0))
                .unwrap()
                .contains("fn s1() { x::SHA512 }")
        );
    }

    #[test]
    fn generic_arguments_are_stripped_past_a_function_types_arrow() {
        assert_eq!(
            strip_generics("m::MapErr<S, fn(E<A, !>) -> E<A, B> {E::<..>::into::<..>}, E<A, B>>"),
            "m::MapErr"
        );
        assert_eq!(
            type_name("m::MapErr<S, fn(E<A, !>) -> E<A, B> {E::<..>::into::<..>}, E<A, B>>"),
            "MapErr"
        );
        // (an unmatched bracket stays, as before)
        assert_eq!(strip_generics("a < b"), "a < b");
        assert_eq!(strip_generics("Vec<u8> > x"), "Vec > x");
        let n = in_item(
            "<m::MapErr<S, fn(E<A, !>) -> E<A, B> {E::<..>::into::<..>}, E<A, B>> as \
             s::Service<T>>::poll_ready",
        )
        .unwrap();
        assert_eq!(
            (
                n.name.as_str(),
                n.self_ty.as_deref(),
                n.trait_name.as_deref()
            ),
            ("poll_ready", Some("MapErr"), Some("Service<T>"))
        );
    }

    #[test]
    fn calls_written_as_syntax_are_at_their_token() {
        assert_eq!(
            check::operator_of("core::ops::try_trait::FromResidual::from_residual"),
            Some("?")
        );
        assert_eq!(
            check::operator_of(
                "<core::result::Result<T, F> as core::ops::try_trait::FromResidual<R>>::from_residual"
            ),
            Some("?")
        );
        assert_eq!(
            check::operator_of("core::ops::try_trait::Try::branch"),
            Some("?")
        );
        assert_eq!(
            check::operator_of("<P as core::ops::arith::Mul<S>>::mul"),
            Some("*")
        );
        assert_eq!(check::operator_of("m::from_residual"), None);
        // `x[i]` indexes
        assert_eq!(
            check::operator_of(
                "<h::Hash as core::ops::index::Index<core::ops::range::RangeFull>>::index"
            ),
            Some("[")
        );
        // `.await` polls
        assert_eq!(
            check::operator_of("<h::Connecting<T> as core::future::future::Future>::poll"),
            Some("await")
        );
        assert_eq!(check::operator_of("h::Connecting::<T>::poll"), None);
    }

    #[test]
    fn a_types_defaults_are_read_from_its_definition() {
        let src = Source::new(
            "pub struct Named<F = File> { f: F }\nstruct Plain;\nenum E<'a, T: Iterator<Item = u8> = Bytes, const N: usize = 4> { A(&'a T) }\n",
            true,
            false,
        );
        assert_eq!(
            type_defaults(&src, "Named"),
            Some(vec![Some("File".to_string())])
        );
        assert_eq!(type_defaults(&src, "Plain"), Some(vec![]));
        assert_eq!(
            type_defaults(&src, "E"),
            Some(vec![Some("Bytes".to_string()), Some("4".to_string())])
        );
        assert_eq!(type_defaults(&src, "Missing"), None);
    }

    #[test]
    fn aliases_are_replaced_with_their_arguments() {
        let mut aliases = |n: &str| -> Vec<String> {
            match n {
                "Tag" => vec!["Output<Sha256>".into()],
                "kem::Ciphertext<>" | "Output<>" => {
                    vec!["K|Array<u8, <K as Kem>::Size>".into()]
                }
                "Pair<>" => vec!["A,B|(B, A)".into()],
                _ => Vec::new(),
            }
        };
        assert_eq!(
            expand_aliases("From<&kem::Ciphertext<XWing>>", &mut aliases, 3),
            "From<&Array<u8, <XWing as Kem>::Size>>"
        );
        assert_eq!(
            expand_aliases("Pair<u8, Vec<u16>>", &mut aliases, 3),
            "(Vec<u16>, u8)"
        );
        // one level, then the generic alias it names
        assert_eq!(
            expansions("Tag", &mut aliases),
            vec![
                "Tag".to_string(),
                "Output<Sha256>".to_string(),
                "Array<u8, <Sha256 as Kem>::Size>".to_string()
            ]
        );
        // a name given other arguments than the alias takes is a type
        assert_eq!(
            expand_aliases("Output<A, B>", &mut aliases, 3),
            "Output<A, B>"
        );
    }

    #[test]
    fn items_are_read_from_nested_and_foreign_impl_paths() {
        // a type declared in a closure of a method, implementing a trait
        let n =
            in_item("<<a::Noise as a::Init>::leader::{closure#0}::Fin as a::Finalizer>::finalize")
                .unwrap();
        assert_eq!(n.name, "finalize");
        assert_eq!(n.self_ty.as_deref(), Some("Fin"));
        assert_eq!(n.trait_name.as_deref(), Some("Finalizer"));
    }

    #[test]
    fn a_statics_block_binds_its_variables() {
        let src = Source::new(
            "static A: Block<Ctr<Aes128>> = Block(PhantomData);
static T: LazyLock<HashMap<&'static str, &(dyn Cipher + Send)>> =
    LazyLock::new(|| {
        let mut h: HashMap<&'static str, &(dyn Cipher + Send)> = HashMap::new();
        h.insert(1, &A);
        h
    });
",
            true,
            false,
        );
        let at = src.idx((5, 8));
        assert!(matches!(lookup(&src, at, "h"), Some(Found::Bind(_))));
        let a = src.idx((5, 20));
        assert_eq!(
            expr_type(&src, a, src.idx((6, 0)), 4).as_deref(),
            Some("Block<Ctr<Aes128>>")
        );
    }

    #[test]
    fn a_generic_header_is_told() {
        use super::files::generic_header;
        assert!(generic_header("fn make_rng<R: SeedableRng>() -> R "));
        assert!(generic_header("pub fn fill(rng: &mut impl Rng, n: usize) "));
        assert!(!generic_header(
            "fn new<'a, const N: usize>(k: &'a [u8; N]) -> impl Sized "
        ));
    }

    #[test]
    fn what_the_compiler_records_is_read() {
        use super::witness::{StepKind, line_mark, owner_detail, split_via, written_whole};
        // a macro's code: where it is written, how it reads, the expansions it is in, each
        // with its invocation's fingerprint
        let w = written_whole(
            "src/h.rs:19:17-19:40 as `$crate::h::_chain` line #7fd81dce (by macro chained! at \
             src/h.rs:34:33-34:91 line #0a0b0c0d defined src/h.rs:17-24, by macro long! at \
             src/m.rs:17:12-17:24 line #01020304 defined src/h.rs:32-36)",
        )
        .unwrap();
        assert_eq!(w.steps[0].line.as_deref(), Some("0a0b0c0d"));
        assert_eq!((w.at.start, w.at.end), ((19, 17), (19, 40)));
        assert_eq!(w.text.as_deref(), Some("$crate::h::_chain"));
        assert_eq!(w.line.as_deref(), Some("7fd81dce"));
        assert_eq!(w.steps.len(), 2);
        assert_eq!(w.steps[1].kind, StepKind::Macro);
        assert_eq!(w.steps[1].def, Some(("src/h.rs".to_string(), 32, 36)));
        // an item whole; one with no name, as it starts
        let w = written_whole("src/a.rs:60:7-60:16 within 60:4-62:5").unwrap();
        assert_eq!(w.within, Some(((60, 4), (62, 5))));
        assert!(written_whole("src/a.rs:60:7-60:16 and more").is_none());
        let w = written_whole("src/a.rs:9:18-9:28 as `|d: &[u8]|` line #0a0b0c0d within 9:18-13:9")
            .unwrap();
        assert_eq!(w.text.as_deref(), Some("|d: &[u8]|"));
        assert_eq!(w.within, Some(((9, 18), (13, 9))));
        // the occurrence's own item, and another sharing the occurrence, by name
        assert_eq!(
            owner_detail("owner at src/a.rs:60:7-60:16"),
            Some((None, "src/a.rs:60:7-60:16"))
        );
        assert_eq!(
            owner_detail("owner `<a::K as a::T>::g` at src/a.rs:64:7-64:8"),
            Some((Some("<a::K as a::T>::g"), "src/a.rs:64:7-64:8"))
        );
        assert_eq!(owner_detail("owned by a::f"), None);
        // a step: the call of a function under another name, in a rewrite, with its caller
        let (step, via) = split_via(
            "instantiated by a::remote::{closure#0} at src/a.rs:73:5 (call of \
             `core::future::future::Future::poll`, to 73:10 as `await` line #01020304, from \
             src/a.rs:73:5-73:10 as `await` (by rewrite await at src/a.rs:73:5-73:10), caller at \
             src/a.rs:69:46-75:1 within 69:46-75:1)",
        )
        .unwrap();
        assert_eq!(
            step,
            "instantiated by a::remote::{closure#0} at src/a.rs:73:5"
        );
        let via = via.unwrap();
        assert_eq!(
            via.named.as_deref(),
            Some("core::future::future::Future::poll")
        );
        assert_eq!((via.to, via.text.as_deref()), ((73, 10), Some("await")));
        assert!(via.from.is_some() && via.caller.is_some());
        // a step without a record is left as it is; one whose record cannot be read is an error
        assert!(split_via("instantiated by a::f").unwrap().1.is_none());
        assert!(split_via("instantiated by a::f at src/a.rs:1:2 (call, to x)").is_err());
        // a path's last name, as a macro writes the path
        // a qualified path's trait: the crate of an implementation for a type of the standard
        // library is the trait's
        assert_eq!(
            qualified_trait("alloc::vec::Vec<u8> as aead::Buffer>::extend_from_slice"),
            Some("aead::Buffer")
        );
        assert_eq!(
            qualified_trait("D as digest::Digest<fn(u8) -> u8>>::update"),
            Some("digest::Digest<fn(u8) -> u8>")
        );
        assert_eq!(qualified_trait("T>::new"), None);
        let last = |t: &str| super::witness::last_segment(t);
        assert_eq!(
            last("$mode::$mode2::<aes::Aes128>::new").as_deref(),
            Some("new")
        );
        assert_eq!(last("ring::digest::$alg").as_deref(), Some("$alg"));
        assert_eq!(last("<$t as Digest>::digest").as_deref(), Some("digest"));
        assert_eq!(last("$crate::h::chain::<$h>").as_deref(), Some("chain"));
        assert_eq!(last("Vec<u8>::r#new").as_deref(), Some("r#new"));
        assert_eq!(last("$a + $b::c"), None);
        assert_eq!(last("f(a::b)"), None);
        // a fingerprint is of a column of a line
        assert_ne!(line_mark("a.f(b)", 2), line_mark("a.f(b)", 3));
        assert_ne!(line_mark("a.f(b)", 2), line_mark("c.f(b)", 2));
        assert_eq!(line_mark("a.f(b)", 2), line_mark("a.f(b)", 2));
    }
    #[test]
    fn a_procedural_macro_package_is_known_by_its_manifest() {
        use super::manifest::in_proc_macro_package;
        let root = std::env::temp_dir().join(format!("rcbom-pm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let put = |dir: &str, manifest: &str| {
            let d = root.join(dir).join("src");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(root.join(dir).join("Cargo.toml"), manifest).unwrap();
            d.join("lib.rs")
        };
        let package = "[package]\nname = \"p\"\nversion = \"0.1.0\"\n";
        let a = put(
            "a",
            &format!("{package}[lib]\nproc-macro = true # a macro crate\n"),
        );
        let b = put(
            "b",
            &format!("{package}[lib]\ncrate-type = [\n  \"proc-macro\",\n]\n"),
        );
        let c = put("c", &format!("{package}[lib]\nproc-macro = false\n"));
        let d = put(
            "d",
            &format!("{package}[dependencies]\nproc-macro = true\n"),
        );
        // (a workspace's manifest without a package is not the file's: the one above it is)
        let e = put("a/ws", "[workspace]\nmembers = []\n");
        let f = put(
            "c/ws",
            "[workspace]\nmembers = []\n[lib]\nproc-macro = true\n",
        );
        assert!(in_proc_macro_package(&a));
        assert!(in_proc_macro_package(&b));
        assert!(!in_proc_macro_package(&c));
        assert!(!in_proc_macro_package(&d));
        assert!(in_proc_macro_package(&e));
        assert!(!in_proc_macro_package(&f));
        let _ = std::fs::remove_dir_all(&root);
    }
}
