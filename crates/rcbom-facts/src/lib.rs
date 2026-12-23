//! Facts written by `rcbom-driver` (one JSON file per compiled crate) and read by
//! `rcbom-analysis`. The driver is knowledge-base agnostic apart from a crate filter: it reports
//! every place where code names a function, type or static of a crate the knowledge base knows,
//! with the source position of that name. Matching against the knowledge base happens on the
//! stable side, on these structured facts, never on printed MIR.

use serde::{Deserialize, Serialize};

/// The keys of the facts whose strings are the source's own text, or name no item: a crate
/// named there is named as the source names it.
const TEXT_KEYS: [&str; 16] = [
    // (a type the facts have no tree for, as the compiler prints it for a reader: its paths
    // are as seen from the code, a module's without its crate; `TyTree::Other`, `::Param`)
    "Other",
    "Param",
    // (a type parameter's name: of an `impl Trait` argument, the source's text of it)
    "param",
    "text",
    "line_text",
    "head",
    "mark",
    "file",
    "cwd",
    "macro_name",
    "package",
    "version",
    "unit",
    "artifact",
    "kind",
    "tier",
];

/// The keys of the facts whose strings are a crate's name alone (`CrateRef::name`,
/// `CrateInfo::name`, `Origin::Call::krate`, a walk's `own`).
const CRATE_KEYS: [&str; 3] = ["name", "krate", "own"];

/// Whether `s` names the crate `name` at the start of a path (`name::..` not after `::` or
/// inside another name), without an identity.
pub fn names_bare(s: &str, name: &str) -> bool {
    let mut from = 0;
    while let Some(i) = s[from..].find(name) {
        let at = from + i;
        let before = s[..at].chars().next_back();
        let after = &s[at + name.len()..];
        if !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ':')
            && (after.starts_with("::") || (after.is_empty() && at == 0))
        {
            return true;
        }
        from = at + name.len();
    }
    false
}

/// The names of `names` that a string of the facts read from `json` (one value, or several
/// one after the other) names without an identity (`names_bare`), the source's text apart
/// (`TEXT_KEYS`): read as it is written, a string at a time, whatever the facts' shape.
pub fn bare_in_facts(json: impl std::io::Read, names: &[String]) -> Vec<String> {
    bare_strings(json, names).into_iter().map(|b| b.0).collect()
}

/// `bare_in_facts`, with the first string found for each name and the key it is under.
pub fn bare_strings(
    json: impl std::io::Read,
    names: &[String],
) -> Vec<(String, Option<String>, String)> {
    use std::io::Read;
    let mut found: std::collections::BTreeMap<String, (Option<String>, String)> =
        Default::default();
    // (the key the values being read are under, for each object and array being read)
    let mut keys: Vec<Option<String>> = vec![None];
    let (mut text, mut escaped, mut in_string) = (Vec::<u8>::new(), false, false);
    let mut last: Option<String> = None;
    for b in std::io::BufReader::new(json).bytes().map_while(Result::ok) {
        if in_string {
            match b {
                _ if escaped => {
                    escaped = false;
                    text.push(b);
                }
                b'\\' => escaped = true,
                b'"' => {
                    in_string = false;
                    last = Some(String::from_utf8_lossy(&text).into_owned());
                    text.clear();
                }
                _ => text.push(b),
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        // a string just read: a key where a colon follows, a value otherwise
        if let Some(s) = last.take() {
            if b == b':' {
                // (a map's key may be a path too: a type's, in the fields by type)
                for n in names {
                    if !found.contains_key(n) && names_bare(&s, n) {
                        found.insert(n.clone(), (None, s.clone()));
                    }
                }
                if let Some(k) = keys.last_mut() {
                    *k = Some(s);
                }
                continue;
            }
            let key = keys.last().and_then(|k| k.as_deref());
            if !key.is_some_and(|k| TEXT_KEYS.contains(&k)) {
                for n in names {
                    // (the name alone is the crate's where a crate is named, a field's or a
                    // variable's elsewhere: `HttpsConnector`'s field `http`)
                    if s == *n && !key.is_some_and(|k| CRATE_KEYS.contains(&k)) {
                        continue;
                    }
                    if !found.contains_key(n) && names_bare(&s, n) {
                        found.insert(n.clone(), (key.map(str::to_string), s.clone()));
                    }
                }
            }
        }
        match b {
            b'"' => in_string = true,
            // (an array's values are under the key the array is under)
            b'{' | b'[' => {
                let k = keys.last().cloned().flatten();
                keys.push(if b == b'[' { k } else { None });
            }
            b'}' | b']' if keys.len() > 1 => {
                keys.pop();
            }
            _ => {}
        }
    }
    found.into_iter().map(|(n, (k, s))| (n, k, s)).collect()
}

/// The owner of a followed closure's own parameters in `Origin::Call::fed`.
pub const CLOSURE_INPUT: &str = "<input>";

/// What follows a crate's name where a build holds two packages whose libraries have that
/// name (rustls-webpki 0.101 and 0.103, both `webpki`): the identity of the crate's package
/// (`identity`), sixteen hexadecimal digits, after this mark.
///
/// Functions are followed across crates by their paths, and a path starts with its crate's
/// name: with two crates of one name, what one's functions pass and return was the other's
/// too. The driver, which knows the crate of every item it names, writes such a crate's name
/// with its identity wherever it writes it (`webpki__rcbomv0123456789abcdef::verify::..`), so
/// the two are two names to everything that joins by path; a CBOM names them as the source
/// does (`real`). `cargo cbom` tells the driver which names are of two packages
/// (`DUP_CRATES_ENV`): none of the crates the knowledge base describes, whose names its
/// entries are matched by.
pub const ALIAS_MARK: &str = "__rcbomv";

/// The environment variable naming, to the driver, the crates whose name two packages of the
/// build share: a line for each such package, `name<TAB>identity<TAB>directory` (the crate's
/// name, `identity` of the package, the directory of its `Cargo.toml`). The driver finds the
/// package of a crate it sees by the directory its root file is in.
pub const DUP_CRATES_ENV: &str = "RCBOM_DUP_CRATES";

/// The identity of a package among those whose crates share a name: sixteen hexadecimal
/// digits made of its name and version. A package's, not a compilation's: cargo compiles one
/// package twice where a build script or a procedural macro uses it too, and the two are one
/// crate to the analysis as two compilations of any other crate are; and the same on every
/// machine, so that no order the analysis sorts names in depends on where it runs.
pub fn identity(package: &str, version: &str) -> String {
    // (FNV-1a, 64 bits)
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in package
        .bytes()
        .chain(std::iter::once(b' '))
        .chain(version.bytes())
    {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// The name of the crate `name` of the package with the identity `id` (`identity`), among
/// several of that name.
pub fn alias(name: &str, id: &str) -> String {
    format!("{name}{ALIAS_MARK}{id}")
}

/// The identity a crate's name was written with (`alias`), if it was.
pub fn identity_of(name: &str) -> Option<&str> {
    let (_, id) = name.rsplit_once(ALIAS_MARK)?;
    (id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

/// A text with every crate named as the source names it: the identities `alias` adds, taken
/// out.
pub fn real(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains(ALIAS_MARK) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(ALIAS_MARK) {
        out.push_str(&rest[..i]);
        let after = &rest[i + ALIAS_MARK.len()..];
        let id = after
            .bytes()
            .take(16)
            .take_while(u8::is_ascii_hexdigit)
            .count();
        // (the mark alone, in a name the source writes so, is no identity)
        if id == 16 {
            rest = &after[16..];
        } else {
            out.push_str(ALIAS_MARK);
            rest = after;
        }
    }
    out.push_str(rest);
    std::borrow::Cow::Owned(out)
}

/// `real`, for the names in `names` alone: a text in which each of them is one crate again,
/// whatever identity the driver gave it.
pub fn real_of<'a>(s: &'a str, names: &[String]) -> std::borrow::Cow<'a, str> {
    if names.is_empty() || !s.contains(ALIAS_MARK) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(ALIAS_MARK) {
        let after = &rest[i + ALIAS_MARK.len()..];
        let id = after
            .bytes()
            .take(16)
            .take_while(u8::is_ascii_hexdigit)
            .count();
        let named = names.iter().any(|n| {
            rest[..i].ends_with(n.as_str())
                && !rest[..i - n.len()]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
        });
        out.push_str(&rest[..i]);
        if id == 16 && named {
            rest = &after[16..];
        } else {
            out.push_str(ALIAS_MARK);
            rest = after;
        }
    }
    out.push_str(rest);
    std::borrow::Cow::Owned(out)
}

/// Bumped whenever the shape below changes; the analysis refuses mismatched facts.
pub const FACTS_VERSION: u32 = 61;

/// How the links name a static's initializer as the owner of what it stores and calls
/// (`FieldStore::func`, `LocalCall::caller`): `static <path> <id>`, so that a value stored there
/// reaches a call only when the static is reachable.
pub fn static_owner(path: &str, id: &str) -> String {
    format!("static {path} {id}")
}

/// The `Origin::Through::callee` of a write into an element of a field holding a list
/// (`v.algorithms[0] = RS512`, `*v.algorithms.first_mut().unwrap() = ..`): the value written is
/// one of the list's, beside the others.
pub const ELEMENT_WRITE: &str = "<element write>";

/// The `Origin::Call::callee` of a `Result`'s error value (`Err(e)`, its argument `e`): the
/// error side, which `ok()`, `?` and `unwrap_or` do not read.
pub const RESULT_ERR: &str = "core::result::Result::Err";

/// The marker of a write into an element of a list by function `writer` (`ELEMENT_WRITE`, then
/// the function).
pub fn element_write(writer: &str) -> String {
    format!("{ELEMENT_WRITE} {writer}")
}

/// The function a list element write marker names (`Some("")` when it names none); `None` for
/// another callee.
pub fn element_writer(callee: &str) -> Option<&str> {
    callee.strip_prefix(ELEMENT_WRITE).map(|w| w.trim_start())
}

/// The prefix of an `Origin::Through::callee` that stands for a value not followed, with why
/// after it (`<not followed> a cell ..`): never a value of the read, a gap beside the values found.
pub const NOT_FOLLOWED: &str = "<not followed>";

/// The `FieldStore::adt` and `Origin::Field::adt` of a tuple's element: stored only in a
/// static's or a constant's initializer (`PAIRS[i].0`); read from any tuple, where the analysis
/// projects it (that static, `Option::zip`'s pair) or says it does not follow it.
pub const TUPLE: &str = "(tuple)";

/// How the links name a named constant's initializer as the owner of what it stores, as
/// `static_owner` does a static's.
pub fn const_owner(path: &str, id: &str) -> String {
    format!("const {path} {id}")
}

/// The path and id of the static (or named constant) an owner names (`static_owner`,
/// `const_owner`).
pub fn owner_static(owner: &str) -> Option<(&str, &str)> {
    owner
        .strip_prefix("static ")
        .or_else(|| owner.strip_prefix("const "))?
        .rsplit_once(' ')
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrateFacts {
    pub facts_version: u32,
    pub krate: CrateInfo,
    /// Places in this crate's own source, scanned per item without following calls.
    /// For fn items without generics, the body is monomorphic; for generic ones, only calls
    /// whose generic arguments are already concrete are kept, except in a library's generic
    /// functions its users can call (and their closures), where a call into a KB crate is kept
    /// with its types as parameters (`TyTree::Param`).
    pub sites: Vec<Site>,
    /// Edges of the data graph that have no source position of their own: statics an
    /// initializer reaches only through evaluation (`static T: Table = make_table();` with
    /// `const fn make_table()` naming `&SHA256`).
    #[serde(default)]
    pub data_edges: Vec<DataEdge>,
    /// Present when this crate has an entry point (a binary): the instance graph walked from
    /// `main` across all crates whose MIR is available. Sites found there are `Reachable`.
    pub reach: Option<Reach>,
    /// How values reach a call from other functions, for the values that can carry an
    /// algorithm or a key (types of knowledge-base crates): what this crate stores in struct
    /// fields, what its functions return, what it passes to functions, and what its statics
    /// hold at run time.
    #[serde(default)]
    pub links: Links,
    /// The field names of this crate's structs, by path as `Origin::Field` names them, when the
    /// knowledge base describes the crate: a boundary model names a field (`Header.alg`), whose
    /// index changes between versions (`Validation.algorithms` is field 8 in jsonwebtoken 9.2,
    /// 9 in 9.3).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub fields: std::collections::BTreeMap<String, Vec<String>>,
    /// The variants of this crate's field-less enums (name, discriminant), by path, when the
    /// knowledge base describes the crate: a constant of one is its discriminant
    /// (`const ALG: Algorithm = Algorithm::ES384` is `Data { value: 4 }`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub variants: std::collections::BTreeMap<String, Vec<(String, i128)>>,
    /// This crate's structs, enums and unions (by path) that implement a trait the knowledge
    /// base asks about (`[[aside]] implements`: `core::error::Error`), with those traits, when
    /// the crate is of the crypto set: read from the crate's own impls.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub implementors: std::collections::BTreeMap<String, Vec<String>>,
}

/// Value flow across the functions of a crate (see `CrateFacts::links`). Flow-insensitive: a
/// field holds any value stored in it anywhere, a parameter any argument passed for it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Links {
    /// `S { f: v }`, `x.f = v`, in function bodies and static initializers.
    pub fields: Vec<FieldStore>,
    /// What a function returns.
    pub returns: Vec<Returned>,
    /// A call of a function outside the knowledge-base crates and the standard library, with
    /// its arguments' origins (`Unknown` for arguments that cannot carry one).
    pub calls: Vec<LocalCall>,
    /// Values a static holds at run time: a `LazyLock`'s or `OnceLock`'s initializer, what
    /// `OnceLock::set` or a write to a `static mut` puts there.
    pub statics: Vec<StaticValue>,
    /// What a function writes through a parameter (`fn set(slot: &mut &Algorithm) { *slot =
    /// &SHA512 }`, `*l.write().unwrap() = a`): `Origin::Written` at its calls.
    #[serde(default)]
    pub writes: Vec<ParamWrite>,
    /// The types the walked code coerces to a trait object (`Box::new(Blob) as Box<dyn
    /// Source>`, a `&'static dyn Trait` in a constant): the implementations a call through
    /// `dyn Source` (an `Origin::Call` whose `self_ty` is `dyn <trait>`) may run.
    #[serde(default)]
    pub coercions: Vec<Coercion>,
    /// The types of `coercions` that are structs or enums, by the name a coercion gives them
    /// (`ty`), as the knowledge base matches types: what a call on a trait object of one of its
    /// traits may run (`Box<dyn DynDigest>` made of a `Sha256` or a `Sha512`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coercion_types: Vec<(String, TyTree)>,
    /// The calls and namings, in the crate's own code, of its generic functions that no other
    /// crate can name (a private function, a private method): every instance of such a function
    /// is made by one of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closed_calls: Vec<ClosedCall>,
    /// The type parameters of this crate's generic functions that a where-clause bounds by a
    /// trait of the crate, with the types the build implements that trait for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closed_bounds: Vec<ClosedBound>,
    /// Instances (`origins::body_name`) whose summaries the instance bound left unrecorded: a
    /// call or a write through one of them is cut, not "returns or writes nothing".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub truncated: Vec<String>,
    /// A call between functions of the program's own crates none of whose arguments can carry
    /// an algorithm (`decode_token(&args)` with the parsed command line): its arguments'
    /// origins, read only to tell whether a value depends on the program's input.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arg_calls: Vec<LocalCall>,
    /// The records of `arg_calls` the driver wrote beside this file and not in it
    /// (`<unit>.argcalls`: each a `LocalCall` in JSON, one after the other): where each one is,
    /// with the two functions it names. They are most of what a program's links hold, and the
    /// analysis reads those of the few functions it asks about (rhwp 0.9.1, of 957,000 lines:
    /// 49,133 records in 937 MB, which took the driver 4 GB to hold).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arg_call_refs: Vec<ArgCallRef>,
    /// The file `arg_call_refs` point into, as the reader of this file found it.
    #[serde(skip)]
    pub arg_calls_file: Option<std::path::PathBuf>,
    /// The crate names the reader of this file made one crate again (`CrateInfo::unaliased`,
    /// of any unit of the build): the records of `arg_calls_file` are read the same way
    /// (`real_of`).
    #[serde(skip)]
    pub one_crate: Vec<String>,
    /// The functions (and instances) taking a `&mut` (or a value holding one) whose summaries
    /// record no write through it: the value left as it was (`fn up(&mut self) {}`), not a
    /// function the driver did not see.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub summarised: Vec<String>,
    /// The functions of the crate (and instances) made a function pointer or a trait object
    /// (`h as fn(D)`, `&h as &dyn Fn(D)`, `Box<dyn Fn(D)>` of `Box::new(h)`), with their type: a
    /// call through a pointer of that type that is not followed may run any of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named: Vec<FnShape>,
    /// Function pointers and trait objects of functions handed where the code that may call
    /// them is not followed (the standard library's `for_each(p)`, `set_hook(b)`, a stop crate's
    /// function), by the function handing them and their type: whatever functions they are may
    /// run there with values not followed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub opaque: Vec<FnShape>,
    /// Calls of a trait's method on a trait object (`t.run(&SHA1)` with `t: &dyn Alg`): the
    /// body each type coerced to it runs (`coercions`) may run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dyn_calls: Vec<DynCall>,
    /// Where the records of the lists above are, for `merge` and the `add_*` (see `Seen`).
    /// Not part of the facts: not written, and the same as any other.
    #[serde(skip)]
    pub index: Indexes,
}

/// Where a list's records are, by their hash: whether it holds one is not a search of it. The
/// driver adds each body's records to its crate's, without duplicates, and searched the list
/// for each: quadratic in what a crate records (chrono-tz 0.8.6's time zones are 596 constants
/// storing 131,506 fields, which took twelve minutes of the thirteen the crate took).
///
/// It follows a list that only grows: records added without it are indexed at the next
/// question, a list grown shorter is indexed again, and a record found is compared whole, so
/// a list changed otherwise is at worst searched in vain. A short list is searched and has
/// no index: most are a few records.
#[derive(Clone, Debug, Default)]
pub struct Seen {
    /// The first record of each hash.
    first: std::collections::HashMap<u64, usize>,
    /// The records whose hash an earlier one has.
    more: Vec<usize>,
    /// How many of the list's records are in the two above.
    indexed: usize,
}

impl Seen {
    /// Up to how many records a list is searched.
    const SHORT: usize = 16;

    fn hash<K: std::hash::Hash + ?Sized>(k: &K) -> u64 {
        use std::hash::Hasher;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        k.hash(&mut h);
        h.finish()
    }

    /// Where `list` has a record whose key (`key` of it) is `k`.
    pub fn position<T, K: std::hash::Hash + Eq + ?Sized>(
        &mut self,
        list: &[T],
        key: impl Fn(&T) -> &K,
        k: &K,
    ) -> Option<usize> {
        if list.len() <= Self::SHORT {
            return list.iter().position(|t| key(t) == k);
        }
        if list.len() < self.indexed {
            *self = Seen::default();
        }
        for (i, t) in list.iter().enumerate().skip(self.indexed) {
            match self.first.entry(Self::hash(key(t))) {
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(i);
                }
                std::collections::hash_map::Entry::Occupied(_) => self.more.push(i),
            }
        }
        self.indexed = list.len();
        let at = |i: &&usize| list.get(**i).is_some_and(|t| key(t) == k);
        self.first
            .get(&Self::hash(k))
            .filter(at)
            .or_else(|| self.more.iter().find(at))
            .copied()
    }

    /// Adds `x` to `list` unless it holds an equal record. Whether it was added.
    pub fn add<T: std::hash::Hash + Eq>(&mut self, list: &mut Vec<T>, x: T) -> bool {
        if self.position(list, |t| t, &x).is_some() {
            return false;
        }
        list.push(x);
        true
    }
}

/// A `Seen` for each list of `Links` that is added to without duplicates.
#[derive(Clone, Debug, Default)]
pub struct Indexes {
    fields: Seen,
    returns: Seen,
    calls: Seen,
    arg_calls: Seen,
    writes: Seen,
    statics: Seen,
    truncated: Seen,
    summarised: Seen,
    named: Seen,
    opaque: Seen,
    dyn_calls: Seen,
}

impl PartialEq for Indexes {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Indexes {}

/// A call of a trait's method on a trait object of `trait_path` (as `Coercion::trait_path`
/// names it), by the trait method's path, and the method's type past the receiver (a `sig` as
/// `FnShape`'s), which the bodies it may run share. The receiver is unknown: it is of whichever
/// type the object holds, made of values another type's are not.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DynCall {
    pub call: LocalCall,
    pub trait_path: String,
    pub sig: String,
}

/// A function (or the function handing a pointer on) and the type of a pointer to it: its
/// number of parameters and `sig` (`fn(&ring::digest::Algorithm) -> ()`, regions erased; `*`
/// for a type not known, which pairs with any).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FnShape {
    pub func: String,
    pub arity: usize,
    pub sig: String,
}

/// Type `ty` (an ADT's defining path with its type arguments, `app::W<app::A>`; `dyn <trait>`
/// for an upcast from another trait object; any other type as rustc prints it) is coerced to
/// `dyn trait_path` at `at`: the cast in a function's body, or the item of the constant or
/// static whose value holds the vtable (none for a span without a position). `methods`: for
/// each method of the trait object (the trait's, its supertraits'), by defining path, the body a
/// call through it runs for `ty`, as the links name it (the type's implementation, or the
/// trait's default body: `Origin::Call::runs`), and its type past the receiver (a `sig` as
/// `FnShape`'s).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Coercion {
    pub trait_path: String,
    pub ty: String,
    pub at: Option<Loc>,
    /// The coercion is written in a static's value (not a constant's, nor a function's).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_static: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<(String, String, String)>,
    /// How the code at `at` starts, and the fingerprint of its line at its column
    /// (`line_mark`): what the place is held to, since no name in the text says which type an
    /// expression has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<String>,
}

/// A call (or a naming as a value) of the generic function `callee`, which only its own crate
/// can name: for each of its type parameters, the type this call gives it, where that is no
/// parameter of the caller's (`self.apply_with_rng(packs, &mut rng())` in a function generic
/// over `packs`' type: `impl Rng` is `ThreadRng`, `impl IntoIterator<..>` the caller's).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClosedCall {
    pub callee: String,
    /// The function the call is in (a closure's: the one it is written in). A type given that
    /// is one of its parameters whole (`TyTree::Param`) is whatever that parameter is.
    #[serde(default)]
    pub caller: String,
    pub args: Vec<ClosedArg>,
}

/// A type parameter of a `ClosedCall`'s callee, by its name as the compiler has it (`T`; for
/// an `impl Trait` argument, the source's text of it), and the type the call gives it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClosedArg {
    pub param: String,
    pub ty: Option<TyTree>,
}

/// Type parameter `param` of the generic function `item` is bounded by `trait_path`, a trait of
/// the function's crate, which the build implements for `types` and no others (jwt's `impl<D:
/// TypeLevelAlgorithmType> SigningAlgorithm for Hmac<D>`: `D` is `Sha256`, `Sha384` or
/// `Sha512`). `open`: another crate can name the trait, and so implement it for a type of its
/// own.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClosedBound {
    pub item: String,
    pub param: String,
    pub trait_path: String,
    pub open: bool,
    pub types: Vec<TyTree>,
}

/// Function `func` writes `value` through its parameter `index`; `value` names its parameters.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ParamWrite {
    pub func: String,
    pub index: usize,
    pub value: Origin,
    /// Written through a borrow the parameter holds, not through the parameter itself: the
    /// fields from its value (behind it, for a `&mut` parameter) to that borrow (`fn wset(w: W) {
    /// *w.slot = v }`: `[0]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<usize>,
}

impl Links {
    /// Adds a field store unless it is recorded. Whether it was added (so the others below).
    pub fn add_field(&mut self, f: FieldStore) -> bool {
        self.index.fields.add(&mut self.fields, f)
    }

    pub fn add_return(&mut self, r: Returned) -> bool {
        self.index.returns.add(&mut self.returns, r)
    }

    pub fn add_call(&mut self, c: LocalCall) -> bool {
        self.index.calls.add(&mut self.calls, c)
    }

    pub fn add_arg_call(&mut self, c: LocalCall) -> bool {
        self.index.arg_calls.add(&mut self.arg_calls, c)
    }

    pub fn add_write(&mut self, w: ParamWrite) -> bool {
        self.index.writes.add(&mut self.writes, w)
    }

    pub fn add_truncated(&mut self, name: String) -> bool {
        self.index.truncated.add(&mut self.truncated, name)
    }

    pub fn add_summarised(&mut self, name: String) -> bool {
        self.index.summarised.add(&mut self.summarised, name)
    }

    pub fn add_named(&mut self, f: FnShape) -> bool {
        self.index.named.add(&mut self.named, f)
    }

    pub fn add_opaque(&mut self, f: FnShape) -> bool {
        self.index.opaque.add(&mut self.opaque, f)
    }

    pub fn add_dyn_call(&mut self, c: DynCall) -> bool {
        self.index.dyn_calls.add(&mut self.dyn_calls, c)
    }

    /// Adds `other`'s records, without duplicates.
    pub fn merge(&mut self, other: Links) {
        for f in other.fields {
            self.add_field(f);
        }
        for r in other.returns {
            self.add_return(r);
        }
        for c in other.calls {
            self.add_call(c);
        }
        for c in other.arg_calls {
            self.add_arg_call(c);
        }
        self.arg_call_refs.extend(other.arg_call_refs);
        for w in other.writes {
            self.add_write(w);
        }
        for s in other.statics {
            let at = self.index.statics.position(
                &self.statics,
                |x| x.def.id.as_str(),
                s.def.id.as_str(),
            );
            match at.map(|i| &mut self.statics[i]) {
                Some(x) => {
                    x.mutable |= s.mutable;
                    for v in s.values {
                        if !x.values.contains(&v) {
                            x.values.push(v);
                        }
                    }
                    for w in s.writers {
                        if !x.writers.contains(&w) {
                            x.writers.push(w);
                        }
                    }
                }
                None => self.statics.push(s),
            }
        }
        for t in other.truncated {
            self.add_truncated(t);
        }
        for f in other.summarised {
            self.add_summarised(f);
        }
        for a in other.named {
            self.add_named(a);
        }
        for a in other.opaque {
            self.add_opaque(a);
        }
        for c in other.dyn_calls {
            self.add_dyn_call(c);
        }
    }
}

/// A value stored in a struct field (or a field of a struct inside it), or in a field of an
/// enum variant built by the program (`KeyPairKind::Ec(kp)`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FieldStore {
    /// Defining path of the struct, or of the enum variant (`rcgen::key_pair::KeyPairKind::Ec`).
    pub adt: String,
    /// The field, then the fields inside it (`c.aead.alg`: `aead`'s index, then `alg`'s).
    pub path: Vec<usize>,
    pub value: Origin,
    /// Defining path of the function storing it, whose parameters `value` names; in a static's
    /// initializer the static (`static_owner`); empty in a constant's or a promoted constant's.
    pub func: String,
    /// Stored through a reference (`self.alg = v` in a `&mut self` method): the struct written
    /// may be a part of another one.
    pub via_ref: bool,
    /// The struct's type arguments, when it has some and they are known (`Wrapper<&ring::
    /// digest::Algorithm>` is not `Wrapper<&ring::aead::Algorithm>`); a read of other
    /// arguments does not see the store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<String>,
}

/// The name under which a method implementing a trait records what it returns, besides its
/// own path: the trait's method and the `Self` type a call names (`Origin::Call`'s `callee`
/// and `self_ty`).
pub fn impl_key(trait_method: &str, self_ty: &str) -> String {
    format!("{trait_method} for {self_ty}")
}

/// What a function returns, or a field of it (`path`, as in `FieldStore`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Returned {
    /// Defining path of the function; for a method implementing a trait's, also recorded
    /// under `impl_key`.
    pub func: String,
    pub path: Vec<usize>,
    pub value: Origin,
}

/// What a facts file says its crate's walk is of (`Reach::artifact`), for a reader that does
/// not hold the rest of the file.
#[derive(Deserialize)]
pub struct WalkOf {
    #[serde(default)]
    pub reach: Option<WalkArtifact>,
}

#[derive(Deserialize)]
pub struct WalkArtifact {
    pub artifact: String,
}

/// The extension of the file a crate's `Links::arg_call_refs` point into, beside its facts.
pub const ARG_CALLS_EXT: &str = "argcalls";

/// A record of `Links::arg_calls` in the file beside the facts: `len` bytes from byte `at`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ArgCallRef {
    pub callee: String,
    pub caller: String,
    pub at: u64,
    pub len: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LocalCall {
    /// Defining path of the function called.
    pub callee: String,
    /// Defining path of the function calling it, whose parameters `args` name.
    pub caller: String,
    pub args: Vec<Origin>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StaticValue {
    pub def: DefRef,
    /// Its contents change at run time (`static mut`, `LazyLock`, `OnceLock`, a lock, an
    /// atomic): it is not data compiled in.
    pub mutable: bool,
    pub values: Vec<Origin>,
    /// Of `values`, those a function of the program puts there at run time, with the function
    /// (by defining path): a value only dead code stores is none the static holds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writers: Vec<(String, Origin)>,
}

/// `owner` (a static) holds a pointer to `target` in its evaluated value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DataEdge {
    pub owner: Owner,
    pub target: DefRef,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrateInfo {
    /// Crate name as rustc sees it (`age_core`).
    pub name: String,
    /// `StableCrateId` of this compilation, used to tell two versions of one crate apart.
    pub stable_id: String,
    /// Cargo package name and version (`age-core`, `0.11.0`), from the env cargo sets for rustc.
    pub package: String,
    pub version: String,
    /// rustc's working directory; relative span paths are relative to it.
    pub cwd: String,
    /// Cargo's unit id for this compilation (`-C extra-filename`, e.g. `-1a2b3c4d5e6f7a8b`):
    /// the facts file is `<name><unit>.json`, and `cargo cbom` keeps only the units of the
    /// current build.
    #[serde(default)]
    pub unit: String,
    /// Every crate this one is compiled against, its dependencies' dependencies too: one name
    /// can be two crates of the build (two versions of a package), and this crate's paths name
    /// the one it sees.
    #[serde(default)]
    pub externs: Vec<CrateRef>,
    /// The crate names of `DUP_CRATES_ENV` that some path of these facts names without the
    /// driver being able to say which of the crates it sees is meant (a path naming both): one
    /// such path is enough for the name to be one crate again to the whole analysis, as
    /// before, since a path that says less than the others joins with none of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unaliased: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CrateRef {
    pub name: String,
    pub stable_id: String,
}

/// A source position. `line` and `col` are 1-based; `col` counts characters, as rustc does.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Loc {
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Tier {
    /// The code exists in a compiled crate.
    Present,
    /// The code is in the instance graph from an entry point of a workspace binary.
    Reachable,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OwnerKind {
    Fn,
    Static,
}

/// The item whose body contains the site.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Owner {
    pub kind: OwnerKind,
    /// Human-readable path, with generic arguments for monomorphized instances.
    pub name: String,
    /// For statics, the def-path hash (matches `DefRef::id`); for fns, the mangled name.
    pub id: String,
    pub krate: CrateRef,
    /// The defining path of the function or static, without an instance's generic arguments:
    /// what `LocalCall::callee` and `Returned::func` name.
    #[serde(default)]
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DefRef {
    pub krate: CrateRef,
    /// Defining path, crate-qualified, independent of re-exports and of the crate that
    /// observed it (`ring::aead::algorithm::AES_256_GCM`).
    pub path: String,
    /// Def-path hash, stable across compilation sessions of the same crate.
    pub id: String,
}

/// A type, reduced to what knowledge-base matching needs. Type aliases are gone: `Aes256Gcm`
/// arrives as `AesGcm<Aes256, UInt<..>>`, with every generic argument, defaults included.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TyTree {
    /// `krate` identifies the exact crate (two versions of sha2 are two crates), so the
    /// knowledge base's version ranges can be applied.
    Adt {
        krate: CrateRef,
        path: String,
        args: Vec<TyTree>,
    },
    Ref(Box<TyTree>),
    Slice(Box<TyTree>),
    Array(Box<TyTree>, Option<u64>),
    Tuple(Vec<TyTree>),
    /// A const generic argument, evaluated when possible.
    Const(Option<u64>),
    /// `dyn Trait`: the traits' defining paths, the principal one first.
    Dyn(Vec<String>),
    /// A generic parameter: the site is not monomorphic.
    Param(String),
    Other(String),
}

// `Call` carries the call's arguments and origins and is much larger than the other variants;
// facts are written once and read once, so boxing would only add indirection to the JSON model.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Target {
    /// A call `callee::<args>(..)`. `callee` is the function as named at the call site (a trait
    /// method stays the trait method). `self_ty` is the type the method belongs to: `Self` of a
    /// trait method, the instantiated self type of an inherent impl (`Hkdf<Sha256, Hmac<..>>`
    /// for `Hkdf::<Sha256>::new`, whose own generic arguments are only `[H, I]`). `args` are
    /// the remaining generic arguments. `method` is the callee's own name. `const_args` has
    /// one entry per value argument: its value when it is an integer constant (`1_000` in
    /// `pbkdf2_hmac::<Sha256>(pw, salt, 1_000, out)`), else `None`.
    Call {
        callee: DefRef,
        method: String,
        self_ty: Option<TyTree>,
        args: Vec<TyTree>,
        const_args: Vec<Option<i128>>,
        /// Where each value argument comes from, within the enclosing body.
        arg_origins: Vec<Origin>,
        /// For each value argument, the length of the array behind it when its type says so
        /// (`&mut [0u8; 32]` passed as `&mut [u8]`).
        arg_lens: Vec<Option<u64>>,
        /// A call through a function pointer or a function held in a place (`let h = digest;
        /// h(&SHA256, d)`): the site is the call's callee expression, and this is where the
        /// function was named.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        through: Option<Loc>,
        /// The function is named here as a value (made a pointer, stored, passed:
        /// `iter.map(Sha256::digest)`), not called: it runs wherever the value is called.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        value: bool,
        /// The function takes `self`: called, its first value argument is its receiver, a value
        /// of `self_ty` or a pointer to one. Not so a function of the type that takes none
        /// (`Sha256::new()`; `<dyn MessageEncrypter>::invalid()`, at which no trait object is).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        takes_self: bool,
        /// The start of the source text where the function was named, and the fingerprint of
        /// that position in its line (`line_mark`): at `through`, or at the site's own position
        /// for a function named as a value (`value`), which a call through the pointer cites.
        /// A naming is held to them as every position a detail gives is: two lines that name
        /// one function for two types in one column are told apart by nothing else.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        named_text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        named_mark: Option<String>,
    },
    /// A call through a function pointer whose function is not named in this body (`(h.f)(..)`,
    /// a parameter, a returned pointer): the site is the call's callee expression; `origin` is
    /// where the pointer comes from, leading to the functions named as values (`Call::value`,
    /// `Origin::Unit::span`). The value arguments as for `Call`.
    Pointer {
        origin: Origin,
        const_args: Vec<Option<i128>>,
        arg_origins: Vec<Origin>,
        arg_lens: Vec<Option<u64>>,
        /// The pointer's type, as `FnShape::sig` gives it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sig: Option<String>,
    },
    /// A reference to a named `const` item, e.g. `&aws_lc_rs::aead::AES_256_GCM`: aws-lc-rs
    /// defines its algorithms as consts, which are copied by value and have no allocation.
    Const { def: DefRef },
    /// A reference to a static, e.g. `&ring::aead::AES_256_GCM`.
    Static { def: DefRef },
}

/// Origin of a value inside one function body, as a bounded tree over def-use chains.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Origin {
    /// A compile-time constant: an integer `value`, or literal data of `len` elements
    /// (`[0u8; 12]`, `b"saltysalt"`).
    Const {
        value: Option<i128>,
        len: Option<u64>,
        span: Option<Loc>,
        /// Literal data all of whose bytes are zero (`[0u8; 64]`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        zero: bool,
        /// A literal index range (`..4`, `4..`, `2..6`): where it starts and ends (none: at
        /// the end), as the elements a write through it covers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        range: Option<(u64, Option<u64>)>,
    },
    /// A named static or const item (`&ring::aead::AES_256_GCM`). `value` is an integer
    /// const's value (`const ITERATIONS: u32 = 600_000`), when the compiler can evaluate it.
    Data {
        def: DefRef,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<i128>,
        /// An item whose value's bytes are all zero (`const ZERO: [u8; 32] = [0; 32]`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        zero: bool,
    },
    /// Argument `index` of the enclosing function, or of `owner` (its defining path) when that
    /// is another: a closure or `async` body reads its parent function's parameter through a
    /// capture (`fn hash_all(alg, ..) { items.map(|d| digest(alg, d)) }`).
    Param {
        index: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<String>,
    },
    /// The result of a call; `args` are the origins of its value arguments. `callee` is the
    /// defining path; `self_ty` the path of the type a method belongs to, when it is an ADT
    /// (`argon2::Argon2` for `<Argon2 as Default>::default`), or `dyn <trait>` for a trait
    /// method called on a trait object (`s.alg()` with `s: &dyn Source`; see `Coercion`).
    Call {
        callee: String,
        krate: String,
        #[serde(default)]
        self_ty: Option<String>,
        args: Vec<Origin>,
        /// Where the callee is named, as for a site: the analysis finds the site of this very
        /// call (`Oaep::new_with_label::<Sha256, _>(..)` passed to `encrypt`) and what it
        /// matched.
        #[serde(default)]
        span: Option<Loc>,
        /// The body the call runs, when the driver resolves it to another than `callee`'s
        /// item: a trait method's implementation for a known `Self` (`<app::Fast as
        /// app::Pick>::alg`) or the trait's default body for it, an instance of a generic
        /// function of the program (`app::pick::<app::Fast>`), whose summaries `Links` records
        /// under that name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runs: Option<String>,
        /// For a call through a function pointer the driver does not resolve in this body
        /// (`callee` is `<indirect>`: a parameter, a field, a table's element), where the
        /// pointer comes from: the functions named as values it may be run there.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pointer: Option<Box<Origin>>,
        /// For a closure followed to what it returns (`callee` is `<closure>`, whose `args` read
        /// its own parameters as `Unknown`): the same value with its parameters as
        /// `Param { owner: Some(CLOSURE_INPUT) }`, for the analysis to give them the value a
        /// combinator passes the closure (`o.map(|x| x)`: the `Option`'s value), where it knows
        /// it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fed: Option<Box<Origin>>,
    },
    /// A value of a type without fields (`rand::rngs::OsRng`, `Option::None`): no data, but the
    /// type itself may say where values come from.
    Unit {
        path: String,
        krate: String,
        /// For an enum variant, its discriminant (`argon2::Algorithm::Argon2i` is 1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<i128>,
        /// For a function item used as a value, where it is named (as its `Call::value` site).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        span: Option<Loc>,
        /// For a function item used as a value, the body it runs when that is another than
        /// `path`'s item, as for `Call::runs`: a trait method's implementation for a known
        /// `Self` (`map(Pick::alg)` on a `Fast`: `<app::Fast as app::Pick>::alg`), an instance of
        /// a generic function of the program (`map(alg_of)`: `app::alg_of::<app::Fast>`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runs: Option<String>,
    },
    /// A buffer written through a borrow that `callee` returned (`for c in key.chunks_mut(16) {
    /// rng.fill_bytes(c) }`, a lock guard): what was written is not followed.
    Through {
        callee: String,
    },
    /// Field `field` of a struct `adt` read from a value whose origin is `base` (a parameter,
    /// a call's result, a static): any value the crate stores in that field (`Links::fields`).
    /// For an enum outside the standard library, `adt` is the variant (`match &self.kind {
    /// KeyPairKind::Ec(kp) => .. }`); a standard-library enum's field (`Some(k)`) is the whole
    /// value.
    Field {
        adt: String,
        field: usize,
        base: Box<Origin>,
        /// The struct's type arguments, as `FieldStore::args`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        args: Option<String>,
    },
    /// What function `callee` writes through its parameter `index` (`Links::writes`), its
    /// parameters being `args`: `set_slot(&mut c.alg)` stores it in `c.alg`. For a trait
    /// method the call does not resolve to one body, `self_ty` says how it dispatches: `dyn
    /// <trait>` (the types coerced to the trait object) or `impl <trait>` (a generic `T:
    /// Trait`: any implementation).
    Written {
        callee: String,
        index: usize,
        args: Vec<Origin>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        self_ty: Option<String>,
        /// The type of the place written, when the function takes it as a trait object (`fn
        /// up_dyn(u: &mut dyn Up)` called with `&mut b`, a `B`: `app::B`): the trait-object
        /// calls inside write with that type's implementation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        place_ty: Option<String>,
        /// Through a borrow the argument holds at these fields (`ParamWrite::path`): `wset(W {
        /// slot: &mut x })` writing `x`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        path: Vec<usize>,
    },
    /// A write of `value` into field `path` of the value it is a part of (`h.alg =
    /// Algorithm::HS384` after `let mut h = Header::default()`), as a part of an `All`. `strong`:
    /// the write happens on every way from the value's definition to the read, so the field
    /// holds `value`, not what the definition put there.
    Set {
        path: Vec<usize>,
        value: Box<Origin>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        strong: bool,
    },
    /// Several definitions reach the value: it is one of these.
    Any(Vec<Origin>),
    /// A value built from all of these parts: the elements of an array or the fields of a
    /// struct built here, the operands of an arithmetic operation, a value with some of its
    /// elements written afterwards (`key[31] = 1`).
    All(Vec<Origin>),
    /// The value depends on its own earlier value (`ctr += 1` in a loop): it changes with
    /// each iteration; the other alternatives say where it starts.
    Loop,
    /// A bound of the search was hit here (depth, width or size): the origin is incomplete.
    Truncated,
    Unknown,
}

impl Origin {
    /// The origin with its parameters that name no owner made parameters of `owner`: a value
    /// a closure captured, as its parent function computes it.
    pub fn params_of(self, owner: &str) -> Origin {
        match self {
            Origin::Param { index, owner: None } => Origin::Param {
                index,
                owner: Some(owner.to_string()),
            },
            Origin::Call {
                callee,
                krate,
                self_ty,
                args,
                span,
                runs,
                pointer,
                fed,
            } => Origin::Call {
                callee,
                krate,
                self_ty,
                args: args.into_iter().map(|a| a.params_of(owner)).collect(),
                span,
                runs,
                pointer: pointer.map(|p| Box::new(p.params_of(owner))),
                fed: fed.map(|f| Box::new(f.params_of(owner))),
            },
            Origin::Field {
                adt,
                field,
                base,
                args,
            } => Origin::Field {
                adt,
                field,
                base: Box::new(base.params_of(owner)),
                args,
            },
            Origin::Written {
                callee,
                index,
                args,
                self_ty,
                place_ty,
                path,
            } => Origin::Written {
                callee,
                index,
                args: args.into_iter().map(|a| a.params_of(owner)).collect(),
                self_ty,
                place_ty,
                path,
            },
            Origin::Any(v) => Origin::Any(v.into_iter().map(|a| a.params_of(owner)).collect()),
            Origin::All(v) => Origin::All(v.into_iter().map(|a| a.params_of(owner)).collect()),
            Origin::Set {
                path,
                value,
                strong,
            } => Origin::Set {
                path,
                value: Box::new(value.params_of(owner)),
                strong,
            },
            o => o,
        }
    }

    /// How many origins the origin is made of (itself and every one inside it), counted up to
    /// `limit + 1`: more than `limit` says it is larger, without reading the rest.
    pub fn nodes(&self, limit: usize) -> usize {
        fn count(o: &Origin, left: &mut usize) {
            if *left == 0 {
                return;
            }
            *left -= 1;
            match o {
                Origin::Call {
                    args, pointer, fed, ..
                } => {
                    args.iter().for_each(|a| count(a, left));
                    pointer.iter().chain(fed).for_each(|a| count(a, left));
                }
                Origin::Field { base, .. } => count(base, left),
                Origin::Written { args, .. } => args.iter().for_each(|a| count(a, left)),
                Origin::Set { value, .. } => count(value, left),
                Origin::Any(v) | Origin::All(v) => v.iter().for_each(|a| count(a, left)),
                _ => {}
            }
        }
        let mut left = limit + 1;
        count(self, &mut left);
        limit + 1 - left
    }

    /// The origin with what lies more than `depth` origins down cut (`Truncated`): facts are
    /// read back by a parser with a nesting bound (serde_json's 128 levels, up to 3 per
    /// origin), whatever bounds the search that built them.
    pub fn capped(self, depth: usize) -> Origin {
        if depth == 0 {
            return Origin::Truncated;
        }
        let cap = |v: Vec<Origin>| v.into_iter().map(|a| a.capped(depth - 1)).collect();
        match self {
            Origin::Call {
                callee,
                krate,
                self_ty,
                args,
                span,
                runs,
                pointer,
                fed,
            } => Origin::Call {
                callee,
                krate,
                self_ty,
                args: cap(args),
                span,
                runs,
                pointer: pointer.map(|p| Box::new(p.capped(depth - 1))),
                fed: fed.map(|f| Box::new(f.capped(depth - 1))),
            },
            Origin::Field {
                adt,
                field,
                base,
                args,
            } => Origin::Field {
                adt,
                field,
                base: Box::new(base.capped(depth - 1)),
                args,
            },
            Origin::Written {
                callee,
                index,
                args,
                self_ty,
                place_ty,
                path,
            } => Origin::Written {
                callee,
                index,
                args: cap(args),
                self_ty,
                place_ty,
                path,
            },
            Origin::Any(v) => Origin::Any(cap(v)),
            Origin::All(v) => Origin::All(cap(v)),
            Origin::Set {
                path,
                value,
                strong,
            } => Origin::Set {
                path,
                value: Box::new(value.capped(depth - 1)),
                strong,
            },
            o => o,
        }
    }
}

/// Origins nested deeper than this are cut when the driver writes them (`Origin::capped`).
pub const MAX_ORIGIN_DEPTH: usize = 30;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Site {
    pub tier: Tier,
    pub owner: Owner,
    /// Where the name appears. For code produced by a macro, this is the outermost macro call
    /// site in the user's source, and `expansion` keeps the position inside the macro.
    pub span: Loc,
    /// The source text of `span` when it is on one line and not inside a macro expansion
    /// (`Sha512_256::digest`, `seal_in_place_append_tag`, `aead::AES_256_GCM`).
    #[serde(default)]
    pub text: Option<String>,
    /// The source line holding the position (for code from a macro, the line of the outermost
    /// call), without its leading and trailing whitespace. Two sites on neighbouring lines can
    /// have the same `text` at the same column (`Ec(kp) => kp.public_key()` above
    /// `Ed(kp) => kp.public_key()`); their lines tell them apart. Of a line too long to carry,
    /// the text around the position (`site_line`).
    #[serde(default)]
    pub line_text: Option<String>,
    pub expansion: Option<Expansion>,
    pub target: Target,
    /// For sites inside a monomorphized generic instance: the calls that created the
    /// instance, innermost first (`seal::<Aes256Gcm>` called at src/main.rs:23).
    pub via: Vec<ViaStep>,
    /// For a site that is a call, which call: what its boundary edges name too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<CallId>,
    /// Where the source names the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_at: Option<ItemAt>,
    /// For a site written inside the invocation of a procedural function-like macro
    /// (`pm::hashed!("text")`): that invocation, as the compiler records the expansion. What
    /// such a macro is handed is in its invocation, and the code it writes has the span it
    /// gives it: a token it was handed, whether or not that token is the code (the literal,
    /// for a call the macro writes to hash it).
    ///
    /// Written there: in the source, or in a macro's code (`expansion`: then the invocation is
    /// in that code too, in the same expansions). And where the invocation that holds the site
    /// is a declared macro's whose code invokes the procedural one (`via!("text")`, of
    /// `macro_rules! via { ($t:tt) => { pm::hashed!($t) } }`): that invocation first, then
    /// each it leads to, to the procedural macro's; of a macro that invokes itself, the
    /// invocation that is not in its own code. Which of its tokens such a macro hands on is
    /// not recorded: the site is in what the procedural macro may have been handed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_of: Vec<ExpansionStep>,
}

/// Where the source names an item, as the compiler records it: its identifier (`f` of `fn f`;
/// for a closure or an `async` block, which have none, where it starts), with the expansions
/// it is in when a macro writes it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ItemAt {
    pub name: Loc,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expansion: Option<Expansion>,
    /// The item whole, to the end of its body, where the compiler has it at hand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Loc>,
    /// For an item with no identifier that the source writes: how the code at `name` starts,
    /// and the fingerprint of that position in its line (`line_mark`). A named item is held to
    /// its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<String>,
}

/// One call, as its site and its boundary edges both name it: where the compiler writes its
/// whole expression (inside a macro's definition, for a macro's code) and the function as named
/// there, before the call is resolved (`core::ops::arith::Mul::mul`,
/// `core::option::Option::unwrap_or_default`). An occurrence made from a site accounts for the
/// edges of its own call, not for every call at its position.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CallId {
    pub span: Loc,
    pub named: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MacroKind {
    /// `name!(..)`: the position is the macro's name at the call.
    Bang,
    /// `#[derive(Name)]`: the position is `Name` inside the derive list.
    Derive,
    /// `#[name]`: the position is the attribute.
    Attr,
    /// A compiler rewrite (`?`, `for`, `async`): the position is ordinary code.
    Desugaring,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Expansion {
    pub kind: MacroKind,
    /// The macro's name as rustc records it (`hash_all`, `ml::sha512_of`, `Clone`); empty for
    /// desugarings.
    pub macro_name: String,
    pub def_site: Loc,
    /// Every expansion the code is in, innermost first, as the compiler records them. The last
    /// is the one `kind` and `macro_name` name, invoked in the source.
    #[serde(default)]
    pub steps: Vec<ExpansionStep>,
    /// The start of the source text at `def_site`: its first line, to 120 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// The fingerprint of `def_site`'s start in its line (`line_mark`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<String>,
}

/// One expansion code is in: a macro invoked, or a rewrite of the language's syntax by the
/// compiler.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExpansionStep {
    pub kind: StepKind,
    /// The macro's name (`hash_all`, `Clone`); empty for a rewrite.
    #[serde(rename = "macro_name")]
    pub name: String,
    /// Where it is invoked: `m!(..)`, the name in `#[derive(..)]`, the attribute; for a
    /// rewrite, the code rewritten. Inside the definition or the invocation of the next step's
    /// macro; in the source for the last step.
    pub call: Loc,
    /// The macro's definition; without a line where the compiler has none (a rewrite, a
    /// built-in macro).
    pub def: Loc,
    /// The fingerprint of the invocation's position in its line (`line_mark`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StepKind {
    /// `name!(..)`.
    Bang,
    /// `#[name]`.
    Attr,
    /// `#[derive(Name)]`.
    Derive,
    /// A rewrite of the language's syntax.
    Rewrite(Rewrite),
    /// Code the compiler adds to a crate (the prelude's import, a test harness, a procedural
    /// macro's).
    Pass,
}

/// The compiler's rewrites of syntax (`rustc_span::DesugaringKind`, each one of the pinned
/// toolchain's).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Rewrite {
    /// `x?`.
    QuestionMark,
    /// `try { .. }`.
    TryBlock,
    /// `do yeet x`.
    Yeet,
    /// `impl Trait` in a type.
    OpaqueTy,
    /// `async { .. }`, `async fn`, an `async` closure.
    Async,
    /// `x.await`.
    Await,
    /// `for p in x { .. }`.
    ForLoop,
    /// `while c { .. }`.
    WhileLoop,
    /// `async Fn()` bounds.
    BoundModifier,
    /// A contract's check.
    Contract,
    /// A pattern type's range.
    PatTyRange,
    /// A format string's literal.
    FormatLiteral,
    /// `a..b`.
    RangeExpr,
}

/// How the code at a position comes to a function the walk reaches from it, as the compiler's
/// code has it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Edge {
    /// A call. `named` is the function it names before the compiler resolves it to the one
    /// that runs (`core::future::future::Future::poll`, `digest::digest::Digest::update`);
    /// empty for a call through a pointer.
    Call { named: String },
    /// A value dropped: its drop glue.
    Drop,
    /// A closure, an `async` block or a coroutine built.
    Built,
    /// A function named as a value: made a function pointer.
    Pointer,
    /// A closure made a function pointer.
    ClosurePointer,
    /// A value made a trait object: the methods its type has for the object's traits, and its
    /// drop glue.
    Object,
    /// A constant whose memory holds function pointers or trait objects.
    Constant,
    /// A static named: what its value holds is reached from there.
    Static,
    /// The value of the caller, a static or a constant, holds it.
    Held,
    /// Nothing the walk read calls it: the linker keeps it by an attribute (`#[used]`,
    /// `#[no_mangle]`), for the loader, the standard library or native code to run. The caller
    /// is `THE_LINKER`.
    Kept,
}

/// What a step names as the caller of an item only the linker keeps (`Edge::Kept`).
pub const THE_LINKER: &str = "the linker";

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ViaStep {
    pub caller: String,
    pub span: Loc,
    /// The source text of the callee expression at the call, when written on one line outside
    /// macros (`decrypt::aes_ctr::<Aes128Ctr>`): it tells the call apart from a neighbour that
    /// instantiates the function with other type arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// How the code there reaches the function instantiated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<Edge>,
    /// The expansions the code there is in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expansion: Option<Expansion>,
    /// Where the source names the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_at: Option<ItemAt>,
    /// The start of the source text at `span`: its first line, to 60 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    /// The fingerprint of `span`'s start in its line (`line_mark`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<String>,
}

/// The longest source line a site carries whole (`Site::line_text`), in bytes: what a site
/// records is bounded, whatever the file. Code is written in lines far shorter; a line longer
/// than this is generated data (a table of megabytes on one line, a call every hundred bytes).
pub const MAX_LINE_TEXT: usize = 4096;
/// What a site carries of a longer line: this many bytes to each side of its position.
pub const LINE_WINDOW: usize = 160;

/// What a site carries of its source line (`Site::line_text`), and what the verifier holds the
/// line it reads to. `line` is the line without its line end, `at` the byte of it the site's
/// position is at. It is the line without the blanks around it; of a line longer than
/// `MAX_LINE_TEXT` bytes, the text `LINE_WINDOW` bytes to each side of the position (to a whole
/// character), with `…` at a side where the line goes on. None for a blank line.
pub fn site_line(line: &str, at: usize) -> Option<String> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.len() <= MAX_LINE_TEXT {
        let line = line.trim();
        return (!line.is_empty()).then(|| line.to_string());
    }
    let at = at.min(line.len());
    let mut lo = at.saturating_sub(LINE_WINDOW);
    while !line.is_char_boundary(lo) {
        lo -= 1;
    }
    let mut hi = (at + LINE_WINDOW).min(line.len());
    while !line.is_char_boundary(hi) {
        hi += 1;
    }
    let cut = |c: bool| if c { "…" } else { "" };
    Some(format!(
        "{}{}{}",
        cut(lo > 0),
        &line[lo..hi],
        cut(hi < line.len())
    ))
}

/// A short fingerprint of a position in its source line, for a detail to hold where the line
/// itself cannot be quoted: FNV-1a over the line's bytes with a zero byte where the position is
/// (`col` characters in, from 0), as 8 hexadecimal digits. Another line, or another column of
/// the same line, has another.
pub fn line_mark(line: &str, col: usize) -> String {
    let at = line.char_indices().nth(col).map_or(line.len(), |(i, _)| i);
    let mut h: u32 = 0x811c_9dc5;
    let mut eat = |b: u8| {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    };
    line.as_bytes()[..at].iter().for_each(|b| eat(*b));
    eat(0);
    line.as_bytes()[at..].iter().for_each(|b| eat(*b));
    format!("{h:08x}")
}

/// Where in `text` the path naming `name` starts, for a span the compiler ran from an earlier
/// writing of a macro's fragment to the path's end: `text` starts with a metavariable (`$ty`)
/// and is not one path, and from a later writing of that metavariable on it is one, whose last
/// name is `name` (`$ty>]; .. Box::new($ty::new` and `new`: at the last `$ty`). None for any
/// other text, a path whole included.
///
/// The compiler makes such a span where a procedural macro hands a fragment's own tokens on
/// (`paste!` does for `$ty::new()`): it joins the type's token, written at the invocation, to
/// the macro's `::new` by the first place the macro writes `$ty`, the one place it records.
pub fn fragment_path(text: &str, name: &str) -> Option<usize> {
    let var_len = metavar(text)?;
    let var = &text[..var_len];
    if path_end(text).is_some() {
        return None;
    }
    text.match_indices(var)
        .filter(|(i, _)| *i > 0)
        .filter(|(i, _)| {
            let after = text[i + var_len..].chars().next();
            !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
        .find(|(i, _)| path_end(&text[*i..]) == Some(name))
        .map(|(i, _)| i)
}

/// The length of the metavariable `text` starts with (`$ty`).
fn metavar(text: &str) -> Option<usize> {
    let rest = text.strip_prefix('$')?;
    let n = rest
        .char_indices()
        .find(|(_, c)| !(c.is_alphanumeric() || *c == '_'))
        .map_or(rest.len(), |(i, _)| i);
    (n > 0).then_some(1 + n)
}

/// For a text that is one path (names, metavariables and `<..>` groups joined by `::`), its
/// last name; None for any other text.
fn path_end(text: &str) -> Option<&str> {
    let b = text.as_bytes();
    let mut i = 0;
    let mut last = None;
    let skip_space = |mut i: usize| {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    loop {
        i = skip_space(i);
        match *b.get(i)? {
            b'<' => {
                let mut depth = 0usize;
                loop {
                    match *b.get(i)? {
                        b';' | b'{' | b'}' => return None,
                        b'<' => depth += 1,
                        // (`->` of a function type is no closing bracket)
                        b'>' if i > 0 && b[i - 1] == b'-' => {}
                        b'>' => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            c => {
                let start = i;
                if c == b'$' {
                    i += 1;
                }
                let from = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] >= 0x80)
                {
                    i += 1;
                }
                if i == from {
                    return None;
                }
                if c != b'$' {
                    last = Some(&text[start..i]);
                }
            }
        }
        i = skip_space(i);
        if i == b.len() {
            return last;
        }
        if !text[i..].starts_with("::") {
            return None;
        }
        i += 2;
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reach {
    /// The artifact walked: `bin <name>` for a binary (cargo's target name), `lib <package>` for
    /// a library of the workspace (its public API).
    #[serde(default)]
    pub artifact: String,
    pub instances: usize,
    /// The walk stopped at the instance limit; the reachable tier is incomplete.
    pub truncated: bool,
    /// Statics referenced from reachable code. Statics they refer to in turn are closed over
    /// by the analysis, using the static-owned sites of every crate.
    pub statics: Vec<DefRef>,
    /// Owner ids of the reached function instances (mangled names), and the def-path hashes
    /// of their definitions: sites found by the per-item scan inside one of them, generic or
    /// not, are reachable too.
    pub fns: Vec<String>,
    /// The defining paths of the reached functions (as `Links` names them): a value named in
    /// one of them reaches a call at run time.
    #[serde(default)]
    pub paths: Vec<String>,
    /// The symbols of the compiler's shims the walk went through (drop glue, a closure's
    /// `call_once`, a tuple's `clone`): with `fns`, what the walk reached, for the check against
    /// the linker (`cargo cbom --check-walk`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shims: Vec<String>,
    /// The symbols of the instances that only the methods of trait objects nothing uses reach
    /// (a `Box<dyn Buf>` made and handed to code that never calls it): compiled into the
    /// binary, since a vtable holds them, and not run as far as the walk sees. For the check
    /// against the linker; their sites are not reachable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncalled: Vec<String>,
    /// The symbols of the instances that only code behind a branch on a constant reaches
    /// (`match T::KIND { Kind::Timed => f(|x| ..), _ => None }` in the instance of a `T` whose
    /// `KIND` is another): never run, and left out of the walk, as an optimised build leaves
    /// them out of the binary; a build without optimisation, as the check against the linker
    /// makes, compiles them. For that check; their sites are not reachable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folded: Vec<String>,
    /// Of those, a library's generic functions its users may call, which no instance walks
    /// (only a caller has their type arguments): reached, but not walked.
    #[serde(default)]
    pub generic: Vec<String>,
    /// The crates whose code the walk reached, inside the algorithm crates too (followed there
    /// for this only): the packages that run.
    #[serde(default)]
    pub crates: Vec<CrateRef>,
    /// `crates` is complete (no walk limit was hit).
    #[serde(default)]
    pub crates_complete: bool,
    /// What the points-to analysis (`RCBOM_PTA`) found, when it ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub points_to: Option<PointsTo>,
    /// The calls of the walked code into a crate of the crypto set other than the caller's: the
    /// edges a CBOM accounts for (`rcbom:run:boundary-check`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boundary: Vec<BoundaryEdge>,
    /// What the walk says of the functions the advisories name (`ADVISORIES_ENV`), one answer
    /// for each asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<AdvisoryAnswer>,
    /// Where the results of hashes and of random draws go.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<ResultOf>,
}

/// The variable by which `cargo cbom` asks the walks about the security advisories that match a
/// package of the build: a line for each function an advisory names, `lib<TAB>dir<TAB>path`, the
/// crate name of the package's library, the package's directory, and the function's path as the
/// advisory writes it; an empty path asks whether any code of the package is reached. Only the
/// crates that are walked read it, and the compiler tracks it for them alone: a new advisory
/// database has them checked again, and nothing else of the build.
pub const ADVISORIES_ENV: &str = "RCBOM_ADVISORIES";

/// The answer of one artifact's walk to one question of `ADVISORIES_ENV`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AdvisoryAnswer {
    /// The package's directory and the path, as asked.
    pub dir: String,
    pub path: String,
    pub found: Found,
}

/// Whether an artifact's code reaches what an advisory names. `NotReached` is said only where
/// nothing is left open: the name is one the compiler resolves in the version built, the walk
/// was complete, and no way to the function was met that the walk does not follow.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Found {
    /// No crate of the package is linked into the artifact: nothing in it refers to one.
    NotLinked,
    /// The path names nothing in the version built.
    Unresolved,
    /// Nothing leads to it, but for one thing the artifact's walk cannot read: which functions
    /// the compiler ran for the initial values of other crates' statics. `statics`: the root
    /// files of the crates whose statics the artifact has, where a function asked about is one
    /// the compiler can run: where one of those crates depends on the package, it is open.
    NotReached {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        statics: Vec<String>,
    },
    /// The function may be reached in a way the walk does not decide, which this says.
    Open(String),
    /// The function (its instance's name), and the calls that lead to it: its caller first,
    /// the entry point last.
    Reached {
        function: DefRef,
        name: String,
        chain: Vec<ViaStep>,
    },
}

/// Where the result of one call goes, in one function (or instance) making it: every use found
/// of it and of what is computed from it, and why there may be others.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResultOf {
    pub call: CallId,
    /// The instance the call is in.
    pub function: String,
    pub uses: Vec<ResultUse>,
    /// What was not followed: none where the uses are all there are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open: Vec<String>,
    /// For the secret of a key exchange that goes together with a KEM's into a hash or a key
    /// derivation: where, and where else it goes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixed: Option<Mixed>,
}

/// Where a secret goes, followed up to each hash or key derivation that certainly takes the
/// secret of a KEM too. One that does not is no use here: what it makes of the secret is
/// followed on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Mixed {
    /// At least one.
    pub at: Vec<MixedAt>,
    /// The other uses of the secret, or of what was derived of it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uses: Vec<ResultUse>,
    /// What was not followed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open: Vec<String>,
    /// The calls that took it, may be of a hash or a derivation by their names, and with which a
    /// KEM's was not found, which is not to say that there is none: what is made there and used
    /// is not certainly made without.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unseen: Vec<CallId>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MixedAt {
    /// The call that takes both, and as what use of the secret it is written.
    pub call: CallId,
    pub given: ResultUse,
    /// The calls of KEMs whose secrets it takes: of each list, that of one.
    pub with: Vec<Vec<CallId>>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResultUse {
    pub kind: UseKind,
    /// Where: the callee's name for a call, the expression for a comparison or a branch, the
    /// function for a value returned to who is not in the artifact.
    pub at: Loc,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<String>,
    /// The instance the use is in.
    pub function: String,
    /// Does the value certainly come there? Where not, it may: a call that is not read can
    /// write it into more than it does.
    pub sure: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum UseKind {
    /// Argument `arg` of a call that acts on something else than its arguments, compares, or
    /// is one into the crypto set.
    Call {
        callee: String,
        /// Is it one into the crypto set? The boundary check cites or excuses each of those.
        crypto: bool,
        arg: usize,
    },
    /// What a container finds an element by (`of`: the function it is given to).
    Key { of: String },
    /// An operand of `==`, `<`, or given to a function that answers with a truth value.
    Compared,
    /// What the code does next depends on it.
    Branched,
    /// Returned by a function no code of the artifact calls: a library's, to its users.
    Returned,
}

/// A call of walked code into a crate of the crypto set (`RCBOM_KB_CRATES`: the knowledge
/// base's crates and the unmodelled crypto packages) other than the caller's, by the function
/// it resolves to: an implementation for a known type is its crate's (`<orion::aead::SecretKey
/// as Default>::default` is orion's), whether or not the call is a site.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BoundaryEdge {
    /// The calling body, as a site's owner.
    pub owner: Owner,
    /// Where a site of the call is: the callee's name, or the macro call it comes from.
    pub span: Loc,
    /// The function the call resolves to, by its defining path, with its crate.
    pub callee: DefRef,
    /// The trait the callee is a method of, or implements (`core::convert::AsRef`), by its
    /// defining path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trait_path: Option<String>,
    /// The callee is a coroutine's body (an `async fn`'s or block's), polled where it is awaited.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub coroutine: bool,
    /// The structs and enums among the callee's type arguments, behind references
    /// (`rand::rngs::small::SmallRng` for `v.shuffle(&mut small_rng)`), by defining path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    /// The function reaches the call as a value (`hasher.map(|h| h(&d))` with `Some(blake3::
    /// hash)`): it is cited where it is named.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub through_value: bool,
    /// No call: the function is held as a value where the walk finds it, in a reached static's
    /// memory or in that of a constant a walked body uses (`static T: &[F] = &[digest]`). The
    /// position is where code outside the function's crate names it. Cited by the function's
    /// naming there, or by a call through a pointer that names it there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub value: bool,
    /// For a function held as a value that the code at the position does not name: the static
    /// or constant of another crate named there instead, whose value holds the function where
    /// that code can read it (`md5::TABLE[0].1`, were md5 to export a table of its
    /// functions). Cited as any edge, or by an occurrence of the function as it is named in
    /// `held_in`'s own code (`Occurrence::held`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<DefRef>,
    /// With `holder`: the id of the item whose own memory holds the function (the holder, or
    /// a static its value points at), and the ids the function may be named by there (its
    /// own, and that of the trait's method it implements).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_in: Option<(String, Vec<String>)>,
    /// The code making the call runs on behalf of the crypto layer, on every way the walk
    /// reaches it: it is an algorithm crate's or a crate implementing one (`Algorithm`), or a
    /// crypto package's (`Package`), or a generic instance every chain of instantiations of
    /// which starts in such code (nom's parser run on age's closure).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_behalf: Option<Behalf>,
    /// Which call it is (for a call the standard library makes, the program's call into it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<CallId>,
    /// The source text at `span` and its line, as a site's (`Site::text`, `Site::line_text`), and
    /// the macro it comes from: for an occurrence the check cites itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expansion: Option<Expansion>,
    /// A call the standard library makes on the program's behalf, whose body has no source
    /// positions: the standard-library function the walked code called there
    /// (`core::option::Option::unwrap_or_default`, running orion's `SecretKey::default`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub std_entry: Option<String>,
    /// The struct or enum the callee is a function of (the self type of its impl, with its
    /// arguments: `SipHasher13` for `<SipHasher13 as Hasher>::write`): a call the check cites
    /// itself is named by what the knowledge base says of that type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_ty: Option<TyTree>,
    /// Where the source names the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_at: Option<ItemAt>,
    /// As a site's (`Site::input_of`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_of: Vec<ExpansionStep>,
}

/// Whose code a call of `BoundaryEdge` runs for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Behalf {
    /// An algorithm crate's implementation (a stop crate, or a crate implementing one).
    Algorithm,
    /// Another crypto package's code (a protocol crate, a package without entries).
    Package,
}

/// The points-to analysis' answers at the calls into the knowledge-base crates: what each
/// argument may point to, in every copy of the calling body it solved.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PointsTo {
    pub calls: Vec<PtaCall>,
    /// The struct or enum each knowledge-base static or constant the analysis read is
    /// (`ring::digest::SHA256`: `ring::digest::Algorithm`): an argument that points to a value
    /// of one of these types can carry that descriptor.
    pub static_types: Vec<(DefRef, String)>,
}

/// A call into a knowledge-base crate, at its callee expression (as `Site::span` places it).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PtaCall {
    pub at: Loc,
    /// Defining path of the function called.
    pub callee: String,
    /// The instance whose body holds the call: its mangled name (`Owner::id` of the walk's
    /// sites) and its item's def-path hash (`Owner::id` of the per-item scan's).
    pub owner: String,
    pub owner_def: String,
    /// The copy holding the call is reached from the roots through bound calls: an empty
    /// answer there is a value not followed, elsewhere dead code.
    pub live: bool,
    /// Per argument (`None`: not one that can hold a pointer the analysis follows).
    pub args: Vec<Option<PtaArg>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PtaArg {
    /// The knowledge-base statics and constants it may point to.
    pub statics: Vec<DefRef>,
    /// It may point to what code not translated reaches.
    pub unknown: bool,
    /// Other objects it may point to (locals, heap, constant memory).
    pub others: usize,
    /// The struct or enum it points to (`ring::digest::Algorithm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointee: Option<String>,
    /// It is itself a pointer to that type (`&Algorithm`), not a value holding one.
    #[serde(default)]
    pub direct: bool,
}

#[cfg(test)]
mod tests {
    use super::{
        FieldStore, LINE_WINDOW, Links, MAX_LINE_TEXT, Origin, Seen, fragment_path, site_line,
    };

    #[test]
    fn a_long_line_is_carried_around_the_position() {
        assert_eq!(
            site_line("  let a = f(x);  \r", 10).as_deref(),
            Some("let a = f(x);")
        );
        assert_eq!(site_line("   \r", 0), None);
        // 0123456789 repeated, a two-byte character in the middle
        let half = "0123456789".repeat(MAX_LINE_TEXT / 10);
        let line = format!("{half}é{half}");
        let at = half.len() + 2 + 300;
        let shown = site_line(&line, at).unwrap();
        assert_eq!(shown.len(), 2 * LINE_WINDOW + 2 * "…".len());
        assert!(shown.starts_with('…') && shown.ends_with('…'));
        assert_eq!(
            &shown["…".len()..][LINE_WINDOW..LINE_WINDOW + 4],
            &line[at..at + 4]
        );
        // at an end of the line nothing is cut there; a cut inside a character takes it whole
        assert!(!site_line(&line, 5).unwrap().starts_with('…'));
        assert!(!site_line(&line, line.len()).unwrap().ends_with('…'));
        let inside = site_line(&line, half.len() + 1 + LINE_WINDOW).unwrap();
        assert!(inside.starts_with("…é"));
        // another position of the same line is another text
        assert_ne!(site_line(&line, at), site_line(&line, at + 1));
    }

    #[test]
    fn a_path_from_a_fragment_is_at_its_own_writing() {
        // (as `paste!` leaves `$ty::new()`: the span starts at the macro's first `$ty`)
        let t = "$ty>];\n\n    impl hash::Hash for [<Hash_ $ty>] {\n        fn start(&self) -> \
                 Box<dyn hash::Context> {\n            Box::new([<HashContent_ $ty>]($ty::new";
        let at = fragment_path(t, "new").unwrap();
        assert_eq!(&t[at..], "$ty::new");
        // a path whole, and a text whose end names another function, stay as they are
        assert_eq!(fragment_path("$ty::new", "new"), None);
        assert_eq!(fragment_path("$ty :: < $ty > :: new", "new"), None);
        assert_eq!(fragment_path(t, "digest"), None);
        assert_eq!(fragment_path("Sha256::new", "new"), None);
        // the path may hold the fragment again: it starts where the rest is one path
        let t = "$ty::A, <$ty as Tr<$ty>>::B, $ty::<$ty>::of";
        assert_eq!(&t[fragment_path(t, "of").unwrap()..], "$ty::<$ty>::of");
        // an expression of two paths is not the second one unless that is what is named
        let t = "$a::X + $a::Y";
        assert_eq!(fragment_path(t, "add"), None);
        assert_eq!(&t[fragment_path(t, "Y").unwrap()..], "$a::Y");
        // another metavariable of the same start is another
        assert_eq!(fragment_path("$t; $ty::new", "new"), None);
    }

    #[test]
    fn a_list_added_to_through_its_index_is_the_one_a_search_makes() {
        // (short and long: past `Seen::SHORT` the list is indexed)
        for n in [5usize, 400] {
            let records: Vec<String> = (0..n * 3).map(|i| format!("r{}", (i * 7) % n)).collect();
            let mut searched: Vec<String> = Vec::new();
            for r in &records {
                if !searched.contains(r) {
                    searched.push(r.clone());
                }
            }
            let (mut seen, mut list) = (Seen::default(), Vec::new());
            let added = records
                .iter()
                .filter(|r| seen.add(&mut list, (*r).clone()))
                .count();
            assert_eq!(list, searched);
            assert_eq!(added, n);
        }
        // records added without the index are found, and one of them is not added again
        let (mut seen, mut list) = (Seen::default(), Vec::new());
        for i in 0..100 {
            seen.add(&mut list, i);
        }
        list.extend(100..200);
        assert!(!seen.add(&mut list, 150));
        assert!(seen.add(&mut list, 200));
        assert_eq!(seen.position(&list, |t| t, &199), Some(199));
        // a list grown shorter is indexed again: what it lost is not found, and is added
        list.truncate(50);
        assert_eq!(seen.position(&list, |t| t, &150), None);
        assert!(seen.add(&mut list, 150));
        assert!(!seen.add(&mut list, 49));
        // by a key: the first record of that key
        let pairs: Vec<(u32, u32)> = (0..300).map(|i| (i % 100, i)).collect();
        let mut seen = Seen::default();
        assert_eq!(seen.position(&pairs, |p| &p.0, &42), Some(42));
        assert_eq!(seen.position(&pairs, |p| &p.0, &100), None);
    }

    #[test]
    fn links_merge_without_duplicates() {
        let store = |i: usize| FieldStore {
            adt: "a::S".into(),
            path: vec![i % 40],
            value: Origin::Unknown,
            func: String::new(),
            via_ref: false,
            args: None,
        };
        let mut all = Links::default();
        for part in 0..10 {
            let mut l = Links::default();
            for i in 0..20 {
                l.add_field(store(part * 4 + i));
                l.add_truncated(format!("f{}", (part + i) % 25));
            }
            all.merge(l);
        }
        assert_eq!(all.fields, (0..40).map(store).collect::<Vec<_>>());
        assert_eq!(all.truncated.len(), 25);
        // (the index is no part of what two `Links` are compared by)
        let plain = Links {
            fields: all.fields.clone(),
            truncated: all.truncated.clone(),
            ..Default::default()
        };
        assert_eq!(all, plain);
    }
}

#[cfg(test)]
mod alias_tests {
    use super::*;

    #[test]
    fn an_identity_is_taken_out_where_it_was_put() {
        let a = alias("webpki", "0123456789abcdef");
        assert_eq!(a, "webpki__rcbomv0123456789abcdef");
        let p = format!("<{a}::A as {a}::B>::f::<core::option::Option<{a}::C>>");
        assert_eq!(
            real(&p),
            "<webpki::A as webpki::B>::f::<core::option::Option<webpki::C>>"
        );
        assert_eq!(real("webpki::A"), "webpki::A");
        // (a name the source writes with the mark and no identity stays)
        assert_eq!(real("x__rcbomv_y::f"), "x__rcbomv_y::f");
        let other = alias("rcgen", "fedcba9876543210");
        let both = format!("{a}::f({other}::G)");
        assert_eq!(
            real_of(&both, &["rcgen".into()]),
            format!("{a}::f(rcgen::G)")
        );
        assert_eq!(real_of(&both, &["gen".into()]), both);
    }

    #[test]
    fn an_identity_is_a_package_versions() {
        // the same for the same package and version, whatever compiled it; another for another
        let v1 = identity("rustls-webpki", "0.101.7");
        assert_eq!(v1, identity("rustls-webpki", "0.101.7"));
        assert_ne!(v1, identity("rustls-webpki", "0.103.1"));
        assert_ne!(identity("ab", "c"), identity("a", "bc"));
        assert_eq!(v1.len(), 16);
        assert_eq!(identity_of(&alias("webpki", &v1)), Some(v1.as_str()));
        assert_eq!(identity_of("webpki"), None);
        assert_eq!(identity_of("x__rcbomv_y"), None);
        // (and what `real` takes out)
        assert_eq!(real(&format!("{}::f", alias("webpki", &v1))), "webpki::f");
    }

    #[test]
    fn a_bare_name_is_found_in_paths_and_not_in_the_source_text() {
        let names = vec!["webpki".to_string()];
        assert!(names_bare("<webpki::A as b::C>::f", "webpki"));
        assert!(names_bare("fn(&webpki::A) -> ()", "webpki"));
        assert!(!names_bare("rustls::webpki::f", "webpki"));
        assert!(!names_bare("mywebpki::f", "webpki"));
        assert!(!names_bare("webpki__rcbomv0123456789abcdef::f", "webpki"));
        let aliased = r#"{"sites":[{"path":"webpki__rcbomv0123456789abcdef::f","text":"webpki::f(x)","paths":["a::b"]}]}"#;
        assert!(bare_in_facts(aliased.as_bytes(), &names).is_empty());
        let bare = r#"{"links":{"calls":[{"caller":"a::b","callee":"c::d::<webpki::T>"}]}}{"x":1}"#;
        assert_eq!(bare_in_facts(bare.as_bytes(), &names), names);
        let in_list = r#"{"reach":{"paths":["a::b","webpki::g"],"text":"q"}}"#;
        assert_eq!(bare_in_facts(in_list.as_bytes(), &names), names);
        let escaped = r#"{"text":"say \"webpki::f\"","file":"webpki::x"}"#;
        assert!(bare_in_facts(escaped.as_bytes(), &names).is_empty());
        // (a map keyed by a path)
        let key = r#"{"fields":{"webpki::T":[{"name":"alg"}]}}"#;
        assert_eq!(bare_in_facts(key.as_bytes(), &names), names);
        // (the name alone: a crate's where a crate is named, a field's elsewhere)
        let field = r#"{"fields":{"a::T":["webpki","alg"]}}"#;
        assert!(bare_in_facts(field.as_bytes(), &names).is_empty());
        let krate = r#"{"callee":{"path":"a::f","krate":{"name":"webpki","stable_id":"0"}}}"#;
        assert_eq!(bare_in_facts(krate.as_bytes(), &names), names);
    }
}
