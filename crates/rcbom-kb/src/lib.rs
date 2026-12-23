//! The knowledge base: which crates are cryptographic (Layer 1) and how their types, statics
//! and functions map to registry-named algorithms (Layer 2). It is data (`data/seed.toml`); this
//! crate loads and validates it.

pub mod registry;

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;

/// The seed shipped with the tool.
pub const SEED: &str = include_str!("../data/seed.toml");

/// The CycloneDX 1.7 schema of the Cryptography Registry's enums (algorithm families, curves),
/// vendored with the registry (`data/NOTICE`).
pub const REGISTRY_SCHEMA: &str = include_str!("../data/cryptography-defs.schema.json");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    version: String,
    #[serde(rename = "crate")]
    crates: Vec<CrateEntry>,
    #[serde(rename = "type", default)]
    types: Vec<TypeEntry>,
    #[serde(rename = "static", default)]
    statics: Vec<StaticRaw>,
    #[serde(rename = "fn", default)]
    fns: Vec<FnRaw>,
    #[serde(rename = "use", default)]
    uses: Vec<UseEntry>,
    #[serde(rename = "protocol", default)]
    protocols: Vec<ProtocolRaw>,
    #[serde(rename = "role", default)]
    roles: Vec<RoleRaw>,
    #[serde(rename = "source", default)]
    sources: Vec<SourceRaw>,
    #[serde(rename = "passthrough", default)]
    passthroughs: Vec<PassthroughRaw>,
    #[serde(rename = "seeded", default)]
    seeded: Vec<SourceRaw>,
    #[serde(rename = "produces", default)]
    produces: Vec<ProducesRaw>,
    #[serde(rename = "operation", default)]
    operations: Vec<OperationRaw>,
    #[serde(rename = "boundary", default)]
    boundaries: Vec<BoundaryRaw>,
    #[serde(rename = "enum", default)]
    enums: Vec<EnumRaw>,
    #[serde(rename = "part", default)]
    parts: Vec<PartEntry>,
    #[serde(rename = "aside", default)]
    asides: Vec<AsideRaw>,
    #[serde(rename = "quantum", default)]
    quantum: Vec<QuantumRaw>,
    #[serde(default)]
    results: ResultsRaw,
    #[serde(default)]
    hybrid: HybridRaw,
    #[serde(default)]
    purpose: PurposeRaw,
    #[serde(rename = "sink", default)]
    sinks: Vec<SinkEntry>,
    #[serde(rename = "advisory", default)]
    advisories: Vec<AdvisoryEntry>,
    #[serde(rename = "offer", default)]
    offers: Vec<OfferEntry>,
    #[serde(default)]
    unmodelled: UnmodelledRaw,
    #[serde(default)]
    semantics: SemanticsRaw,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundaryRaw {
    #[serde(rename = "crate")]
    krate: String,
    path: String,
    #[serde(rename = "use")]
    function: String,
    algorithm: FieldRef,
    #[serde(default)]
    key: Option<FieldRef>,
    #[serde(default)]
    off_by: Option<String>,
    #[serde(rename = "enum")]
    enumeration: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnumRaw {
    #[serde(rename = "crate")]
    krate: String,
    name: String,
    variants: BTreeMap<String, Variant>,
}

/// What some packages' APIs mean, by package (`[semantics]`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SemanticsRaw {
    #[serde(default)]
    draws: Vec<String>,
    #[serde(default)]
    block_modes: Vec<String>,
    #[serde(default)]
    fixed_defaults: Vec<String>,
    #[serde(default)]
    algorithm_getters: Vec<String>,
    #[serde(default)]
    output_steps: Vec<String>,
    #[serde(default)]
    buffer_fills: Vec<String>,
    #[serde(default)]
    generator_suffixes: Vec<String>,
    #[serde(default)]
    wrappers: Vec<String>,
    #[serde(default)]
    value_passes: Vec<String>,
}

fn de_regex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Regex, D::Error> {
    let s = String::deserialize(d)?;
    Regex::new(&s).map_err(serde::de::Error::custom)
}

fn de_opt_regex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Regex>, D::Error> {
    de_regex(d).map(Some)
}

/// What the uses of results mean (`[purpose]`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PurposeRaw {
    /// The primitives that are there to protect, whatever is done with their results.
    protects: Vec<String>,
    /// The functions (`cryptoFunctions`) that do, whatever the algorithm.
    functions: Vec<String>,
    /// The primitives whose data are any content, and those whose data say what is protected.
    encrypts: Vec<String>,
    authenticates: Vec<String>,
    /// The primitives that make what others use, and the families of these that are made for
    /// passwords.
    derives: Vec<String>,
    passwords: Vec<String>,
}

/// A function that says by itself what a digest or a random number given to it is for.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkEntry {
    /// The function's defining path.
    #[serde(deserialize_with = "de_regex")]
    path: Regex,
    /// The arguments it is said of; all where empty.
    #[serde(default)]
    args: Vec<usize>,
    /// The primitives whose results it is said of; all where empty.
    #[serde(default)]
    of: Vec<String>,
    /// Is it a use for security?
    pub security: bool,
    pub because: String,
}

/// How the driver finds the secrets of key exchanges that are only used together with a KEM's
/// (`[hybrid]`): by the names of functions, and of the crates of KEMs.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct HybridRaw {
    /// The primitives that mix what they are given.
    by: Vec<String>,
    /// The kinds of `[[aside]]` that are no use of a secret.
    idle: Vec<String>,
    /// The key exchanges, among the functions of the use `keyderive`.
    agrees: Vec<String>,
    /// The crates whose `encapsulate` gives the secret before the ciphertext, and after it.
    secret_first: Vec<String>,
    secret_second: Vec<String>,
    /// Those that give a state which has all they were given.
    absorbs: Vec<String>,
    /// Those that give back all of their first argument.
    keeps: Vec<String>,
    /// Those that run one function of the program's on it.
    passes: Vec<String>,
    /// Those that give a reference into it.
    views: Vec<String>,
    /// Those that add the second argument to the first, and that write it over the first.
    appends: Vec<String>,
    copies: Vec<String>,
    /// The crates whose `zeroize` and `drop` only write over what they are given.
    clears: Vec<String>,
}

/// How the driver follows the result of a hash or of a random draw (`[results]`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultsRaw {
    /// The functions of `[[use]]` whose results are followed.
    of: Vec<String>,
    /// The functions that make a hasher or a generator, whose results are followed as those of
    /// what it computes.
    makes: Vec<String>,
    /// Modules and types of the standard library that act on something else than what they are
    /// given: a file, a socket, a channel. `!`: but for these, inside of them.
    effects: Vec<String>,
    /// Those of `effects` that give nothing back of what they are given (`!`: but for these).
    ends: Vec<String>,
    /// Types nothing is put into: what a future is polled with.
    apart: Vec<String>,
    /// Errors that say how a call failed, and not with what.
    errors: Vec<String>,
    /// The modules of the containers that find an element by a key.
    keyed: Vec<String>,
    /// Those containers, and those of them whose elements are the keys.
    containers: Vec<String>,
    sets: Vec<String>,
    /// Their functions whose first argument is the key.
    keys: Vec<String>,
    /// Those that give nothing back of the keys but, for an entry, the entry.
    finds: Vec<String>,
    /// Functions of other crates that are a use by themselves, and are not entered.
    named: Vec<String>,
    /// Traits all of whose functions are `named`.
    objects: Vec<String>,
    /// Functions that say nothing of the value's content.
    reads: Vec<String>,
    /// The functions of `[[use]]` that give back what hides the value.
    hides: Vec<String>,
    /// Modules whose functions give back the content of any argument, of whatever type.
    carries: Vec<String>,
    /// Types of the standard library that are text, or a path.
    texts: Vec<String>,
    /// Functions of the standard library that are the one function of the program's they run.
    passes: Vec<String>,
    /// Functions of other crates that give back the bytes they are given as text.
    encodes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsideRaw {
    name: String,
    #[serde(default)]
    traits: Vec<String>,
    #[serde(default)]
    implements: Vec<String>,
    #[serde(rename = "crate", default)]
    krate: Vec<String>,
    #[serde(default)]
    path: Option<String>,
    why: String,
}

/// Calls into a crypto package that are no operation and set up no asset: methods of the
/// `traits` (any type's: a view, a copy, a wipe), functions of a type that implements one of
/// `implements` (an error type's: the compiler's impls say which types those are), or of the
/// crates `krate` whose path inside the crate `pattern` matches. `name` says which kind, for
/// the boundary check's report.
#[derive(Debug)]
pub struct AsideEntry {
    pub name: String,
    /// Why such a call needs no occurrence.
    pub why: String,
    pub traits: Vec<String>,
    /// Traits (by defining path) whose implementors' own functions are such calls.
    pub implements: Vec<String>,
    pub krate: Vec<String>,
    pub pattern: Option<Regex>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuantumRaw {
    family: Vec<String>,
    #[serde(default)]
    name: Option<String>,
    category: u8,
    because: String,
}

/// The NIST security strength category of an algorithm (`[[quantum]]`): of the assets of the
/// `families` whose name `pattern` matches (every name, without one). `category` is what
/// CycloneDX's `nistQuantumSecurityLevel` holds: 1 to 5, or 0 where no category is met.
/// `because` cites where the category is stated.
#[derive(Debug)]
pub struct QuantumEntry {
    pub families: Vec<String>,
    pub pattern: Option<Regex>,
    pub category: u8,
    pub because: String,
}

/// What a package offers in place of the algorithms that a quantum computer breaks
/// (`[[offer]]`), for the `versions` whose published source was read.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferEntry {
    pub package: String,
    /// The primitives of the algorithms it is about.
    pub of: Vec<String>,
    #[serde(deserialize_with = "de_req")]
    pub versions: semver::VersionReq,
    /// The first version that has it.
    #[serde(default, deserialize_with = "de_opt_version")]
    pub since: Option<semver::Version>,
    /// The algorithms that show, reached in the package's own code, that it is on.
    #[serde(default)]
    pub on: Vec<String>,
    /// Do both sides agree on it by themselves, once it is on? What is so then is `done`.
    #[serde(default)]
    pub negotiated: bool,
    pub done: Option<String>,
    /// A feature of the package's that it takes besides, and what is so without.
    pub feature: Option<String>,
    pub enable: Option<String>,
    /// The package's functions and statics that never have it.
    #[serde(default, deserialize_with = "de_opt_regex")]
    pub apart: Option<Regex>,
    /// How it is had.
    pub step: Option<String>,
    /// Or what has to change first, that the program's authors do not decide.
    pub waits: Option<String>,
    pub source: String,
}

/// The functions at fault in an advisory that names none itself (`[[advisory]]`), for the
/// `versions` of its package whose published source was read for them.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryEntry {
    pub id: String,
    #[serde(deserialize_with = "de_req")]
    pub versions: semver::VersionReq,
    pub functions: Vec<String>,
    /// The source of every version has them and not every build compiles them (a feature, a
    /// `cfg`, a pointer width): a build without one has not compiled it.
    #[serde(default)]
    pub optional: bool,
    /// The versions that compile them for a nightly compiler alone, as the analysis's is:
    /// reached here, they are not in what a stable compiler builds.
    #[serde(default, deserialize_with = "de_opt_req")]
    pub nightly: Option<semver::VersionReq>,
    pub because: String,
}

/// Layer 1 for packages without `[[crate]]` entries: which are cryptographic anyway.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnmodelledRaw {
    #[serde(default)]
    crypto: Vec<String>,
    #[serde(default)]
    support: Vec<String>,
    #[serde(default)]
    not_crypto: Vec<String>,
    #[serde(default)]
    generic_methods: Vec<String>,
    #[serde(default)]
    steps: Vec<String>,
    #[serde(default)]
    step_traits: Vec<String>,
    #[serde(default)]
    relays: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationRaw {
    #[serde(rename = "crate")]
    krate: OneOrMany,
    path: String,
    primitive: String,
    #[serde(rename = "use")]
    function: String,
    #[serde(default)]
    algorithm: usize,
    #[serde(default)]
    self_type: bool,
    #[serde(default)]
    setup: bool,
    #[serde(default)]
    shared: bool,
    #[serde(default, deserialize_with = "de_opt_req")]
    versions: Option<semver::VersionReq>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProducesRaw {
    path: String,
    role: String,
    method: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PassthroughRaw {
    path: String,
    args: Vec<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleRaw {
    path: String,
    args: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceRaw {
    kind: String,
    path: String,
}

/// Which value arguments of an API are key material: index -> role (`key`, `nonce`, ...).
#[derive(Debug)]
pub struct RoleEntry {
    pub pattern: Regex,
    pub args: BTreeMap<usize, String>,
}

/// A call whose result is external input or randomness.
#[derive(Debug)]
pub struct SourceEntry {
    pub kind: String,
    pub pattern: Regex,
}

/// A call handing the library a value of the program's type that the library asks for data
/// through a trait method (`SealingKey::new(key, seq)`: ring calls `seq.advance()` for each
/// nonce): the `role` of the call is what the program's implementation of `method` (a suffix of
/// the trait method's path) returns, for the types among the call's generic arguments.
#[derive(Debug)]
pub struct ProducesEntry {
    pub pattern: Regex,
    pub role: String,
    pub method: String,
}

/// A call whose result carries the value of some of its arguments only: the data, not the
/// message of `anyhow::Context::context(result, "msg")` or the engine of
/// `Engine::decode(&STANDARD, input)`.
#[derive(Debug)]
pub struct PassthroughEntry {
    pub pattern: Regex,
    /// Value argument indices whose origins the result has (the receiver is argument 0).
    pub args: Vec<usize>,
}

/// A call that performs an operation whose algorithm is a run-time value (`ring::digest::
/// digest(alg, data)`, `LessSafeKey::seal_in_place_append_tag` on a key built from one): it is
/// always reported, with the algorithms that reach it, or as an unknown algorithm when none
/// does.
#[derive(Debug)]
pub struct OperationEntry {
    pub krates: Vec<String>,
    /// Regex over the callee's path inside its crate, generic arguments removed.
    pub pattern: Regex,
    pub primitive: String,
    /// The `cryptoFunctions` value of the call.
    pub function: String,
    /// The value argument that carries the algorithm (the receiver is argument 0).
    pub algorithm: usize,
    /// The algorithm is the Self type of the call (RustCrypto traits: `Digest::digest` on
    /// `Sha3_256`), not a value.
    pub self_type: bool,
    /// The call sets the algorithm up (`Digest::new`, `KeyInit::new`) without using it: its
    /// occurrence has no use.
    pub setup: bool,
    /// A trait hashes and MACs both implement (`FixedOutput::finalize_fixed`): on a type the
    /// knowledge base does not name, neither is claimed.
    pub shared: bool,
    /// The versions of the crate the entry holds for (all it covers, if none).
    pub versions: Option<semver::VersionReq>,
}

/// A call's value argument (the receiver is argument 0), or a field of the struct behind it
/// (`Header.alg` of `encode(&header, ..)`: struct `adt` by its name, field `field`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldRef {
    pub arg: usize,
    #[serde(rename = "struct", default)]
    pub adt: Option<String>,
    #[serde(default)]
    pub field: Option<String>,
    /// The field is a list the call uses all of (`Validation.algorithms`): a value in it is
    /// beside the others, not instead of them.
    #[serde(default)]
    pub list: bool,
}

/// A protocol crate's API modelled at its boundary (jsonwebtoken's `encode`, `decode`): the
/// algorithm is a variant of an enum (`[[enum]]`) held in a field of the struct an argument
/// points to; with `key`, only the variants the key's family allows.
#[derive(Debug)]
pub struct BoundaryEntry {
    pub krate: String,
    /// Regex over the callee's path inside its crate, generic arguments removed.
    pub pattern: Regex,
    /// The call's use (`sign`; a `mac` asset's is the use of `sign` for MACs, `tag`).
    pub function: String,
    pub algorithm: FieldRef,
    pub key: Option<FieldRef>,
    /// A call on the algorithm's argument that may make the call run no cryptography
    /// (jsonwebtoken's `insecure_disable_signature_validation`): regex over its path.
    pub off_by: Option<Regex>,
    pub enumeration: String,
}

/// One variant of an algorithm enum: its asset, and the key family it needs (the variant name
/// of the key's family enum: jsonwebtoken's `AlgorithmFamily::Hmac`).
#[derive(Clone, Debug, Deserialize)]
pub struct Variant {
    #[serde(flatten)]
    pub algo: Algo,
    #[serde(default)]
    pub key: Option<String>,
}

/// An enum whose values name algorithms (jsonwebtoken's `Algorithm`), by variant name.
#[derive(Debug)]
pub struct EnumEntry {
    pub krate: String,
    pub name: String,
    pub variants: BTreeMap<String, Variant>,
}

/// A package the knowledge base has no `[[crate]]` entry for, recognised as cryptographic from
/// its metadata or the `[unmodelled]` lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unmodelled {
    /// It implements, wraps or binds cryptography; its APIs are not in the knowledge base.
    Crypto,
    /// Crypto-adjacent: encodings of keys and certificates, buffers, constant-time helpers.
    Support,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Algorithm,
    Trait,
    Protocol,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrateEntry {
    pub package: String,
    #[serde(deserialize_with = "de_req")]
    pub versions: semver::VersionReq,
    pub role: Role,
    #[serde(default)]
    pub candidates: Vec<String>,
    #[serde(default)]
    pub backends: BTreeMap<String, String>,
}

impl CrateEntry {
    /// The crate name rustc uses for this package's library.
    pub fn crate_name(&self) -> String {
        self.package.replace('-', "_")
    }
}

/// What every algorithm entry carries.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Algo {
    /// Registry-pattern name; `{param}` or `{1}` placeholders.
    pub asset: String,
    pub family: String,
    pub primitive: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub parameter_set: Option<String>,
    #[serde(default)]
    pub curve: Option<String>,
    #[serde(default)]
    pub functions: Vec<String>,
    #[serde(default)]
    pub note: Option<String>,
    /// A parameter the analysis cannot recover statically; reported, never guessed.
    #[serde(default)]
    pub unresolved: Option<String>,
    /// Key material rather than an algorithm (`private-key`, ...): a CycloneDX
    /// related-crypto-material type. The registry has no name for a key with no scheme.
    #[serde(default)]
    pub material: Option<String>,
    /// Size in bits of the material; a template over the parameters (`{bits}`).
    #[serde(default)]
    pub size: Option<String>,
    /// Parameter values that an optional `[..]` part of the name leaves out
    /// (`{ nonce_bits = "96", tag_bits = "128" }` for AES-GCM).
    #[serde(default)]
    pub defaults: BTreeMap<String, String>,
    /// Placeholders of `asset` (outside its optional `[..]` parts) the analysis left
    /// unresolved when it filled the name: `["hash"]` for `HKDF-{hash}` with no hash found.
    /// Set by the analysis, never by the knowledge base.
    #[serde(skip)]
    pub open: Vec<String>,
    /// What a call matched by a `[[fn]]` entry does when its method is not a listed use
    /// (`keygen` for `RsaPrivateKey::new`). Without it such a call sets the asset up.
    #[serde(default, rename = "use")]
    pub implied_use: Option<String>,
    /// (`[[type]]` entries) Methods whose parameters are not those of the constructor that built
    /// the receiver: `verify_password` takes them from the stored hash,
    /// `hash_password_customized` from its arguments.
    #[serde(default)]
    pub own_params: Vec<String>,
    /// (`[[type]]` entries) Parameters a method of `own_params` uses when its arguments leave
    /// them out: `hash_password_customized(pw, None, ..)` hashes with the crate's default
    /// variant (`{ variant = "id" }` for argon2), not the receiver's.
    #[serde(default)]
    pub own_defaults: BTreeMap<String, String>,
    /// Packages implementing the algorithm under the one whose API is matched (rand_chacha
    /// under rand's `ThreadRng`, getrandom under rand_core's `OsRng`): providers too, where the
    /// build has them as that package's dependencies.
    #[serde(default)]
    pub implemented_by: Vec<String>,
    /// Parameters the algorithm has whatever the call: MD5's digest is 16 bytes
    /// (`{ output_bytes = "16" }`), `blake3::hash` is BLAKE3's unkeyed mode. Reported as
    /// parameters, never part of the name.
    #[serde(default)]
    pub fixed: BTreeMap<String, String>,
    /// (`[[type]]` entries) Parameters a method fixes itself, over those of the constructor
    /// that built its receiver: `hash_password_into(pw, salt, out)` derives `out.len()` bytes
    /// whatever the `Params` say. One the call does not resolve is unknown, not the
    /// constructor's.
    #[serde(default)]
    pub call_params: BTreeMap<String, BTreeMap<String, Param>>,
}

/// An algorithm another computes inside itself (`[[part]]`): the BLAKE2b of Argon2. A component
/// of each asset of family `of` where it is used (not where it is only set up).
#[derive(Debug, Deserialize)]
pub struct PartEntry {
    pub of: String,
    #[serde(flatten)]
    pub algo: Algo,
    /// The parameters of its name, from the outer asset's (`from`).
    #[serde(default)]
    pub params: BTreeMap<String, Param>,
}

#[derive(Debug, Deserialize)]
pub struct TypeEntry {
    #[serde(rename = "crate")]
    pub krate: String,
    pub name: String,
    /// Regex over the type's path inside its crate, when the name alone is ambiguous (rsa's
    /// `pkcs1v15::SigningKey` and `pss::SigningKey`).
    #[serde(default)]
    pub module: Option<String>,
    /// The versions of the crate the entry holds for (all the crate's entry covers, if none):
    /// a name that means another thing in another generation (`pbkdf2::Pbkdf2`, a unit struct
    /// in 0.12 and a value with its algorithm and costs in 0.13).
    #[serde(default, deserialize_with = "de_opt_req")]
    pub versions: Option<semver::VersionReq>,
    #[serde(flatten)]
    pub algo: Algo,
    #[serde(default)]
    pub params: BTreeMap<String, Param>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Param {
    #[serde(default)]
    pub arg: Option<usize>,
    #[serde(default)]
    pub parent_arg: Option<usize>,
    #[serde(default)]
    pub map: BTreeMap<String, String>,
    #[serde(default)]
    pub typenum: bool,
    #[serde(default)]
    pub asset: bool,
    #[serde(default)]
    pub scale: Option<u64>,
    /// Value argument N of the call, when it is an integer constant.
    #[serde(default)]
    pub const_arg: Option<usize>,
    /// The length of the array behind value argument N.
    #[serde(default)]
    pub arg_len: Option<usize>,
    /// Generic arguments of generic arguments: `arg = 0, path = [0]` is the first argument of
    /// the first argument (`ChaChaCore` in `ChaChaPoly1305<StreamCipherCoreWrapper<ChaChaCore<
    /// U10>>, U12>`).
    #[serde(default)]
    pub path: Vec<usize>,
    /// (`[[type]]` entries) The entry matches only when this parameter resolves: the `AES` of
    /// `cbc::Encryptor<C>` holds only when `C` is an AES type, not for `Encryptor<Blowfish>`.
    #[serde(default)]
    pub required: bool,
    /// (`[[fn]]` entries) A fixed value, the crate's own default: `scrypt::Params::recommended()`
    /// is log_n 17, r 8, p 1, 32 bytes. A call the value is passed to can override it (the
    /// output length of `scrypt(.., &params, out)`).
    #[serde(default)]
    pub value: Option<String>,
    /// (`[[part]]` entries) The value of this parameter of the asset the part is inside:
    /// `from = "output_bytes"` for the BLAKE2b that makes an Argon2 tag.
    #[serde(default)]
    pub from: Option<String>,
    /// Capture group N of the regex that places the entry's item (through `map` if given): a
    /// `[[type]]`'s `module`; a `[[fn]]`'s `module` when it has one, its `path` otherwise. The
    /// parameter set a crate names by module: fips204's `ml_dsa_65::KG` and
    /// `ml_dsa_65::try_keygen`.
    #[serde(default)]
    pub group: Option<usize>,
}

/// Capture group `n` of `re` in `text`, when it matched there.
pub fn group(re: &Regex, text: &str, n: usize) -> Option<String> {
    Some(re.captures(text)?.get(n)?.as_str().to_string())
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn into_vec(self) -> Vec<String> {
        match self {
            OneOrMany::One(s) => vec![s],
            OneOrMany::Many(v) => v,
        }
    }
}

#[derive(Debug, Deserialize)]
struct StaticRaw {
    #[serde(rename = "crate")]
    krate: OneOrMany,
    name: String,
    /// Regex over the item's path inside its crate (`aead::quic::`), when the name alone is
    /// ambiguous (`AES_128` is a QUIC header-protection key in `aead::quic`, a CMAC key in
    /// `cmac`).
    #[serde(default)]
    module: Option<String>,
    /// The asset's name when the call that names the descriptor (in its arguments or in its
    /// receiver's construction) is one of these methods: the key-wrapping key of aws-lc-rs's
    /// `key_wrap::AES_256` is AES-256-KW for `wrap`, AES-256-KWP for `wrap_with_padding`.
    #[serde(default)]
    asset_by_method: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "de_opt_req")]
    versions: Option<semver::VersionReq>,
    #[serde(flatten)]
    algo: Algo,
}

#[derive(Debug, Deserialize)]
struct FnRaw {
    #[serde(rename = "crate")]
    krate: OneOrMany,
    path: String,
    #[serde(default)]
    self_type: Option<String>,
    /// With `self_type`: regex over that type's path inside its crate, when the name alone is
    /// ambiguous or the path says a parameter (fips205's `slh_dsa_sha2_128s::PrivateKey`).
    #[serde(default)]
    module: Option<String>,
    #[serde(default)]
    params: BTreeMap<String, Param>,
    #[serde(default, deserialize_with = "de_opt_req")]
    versions: Option<semver::VersionReq>,
    #[serde(flatten)]
    algo: Algo,
}

/// A static or function entry. For functions with `self_type`, the entry's crate is the crate
/// of that type, and the callee may be anywhere (`<Argon2 as Default>::default`).
#[derive(Debug)]
pub struct PatternEntry {
    pub krates: Vec<String>,
    pub pattern: Regex,
    /// Regex the path inside the crate must match: a static's own, the Self type's of a
    /// function entry with `self_type`.
    pub module: Option<Regex>,
    pub self_type: Option<String>,
    pub params: BTreeMap<String, Param>,
    /// For statics: method -> asset name template (`asset_by_method`).
    pub asset_by_method: BTreeMap<String, String>,
    /// The versions of the crate the entry holds for (all the crate's entry covers, if none).
    pub versions: Option<semver::VersionReq>,
    pub algo: Algo,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtocolRaw {
    #[serde(rename = "crate")]
    krate: String,
    path: String,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    versions: BTreeMap<String, String>,
    suites: String,
    groups: String,
    #[serde(default)]
    not_suites: Option<String>,
}

/// A call that configures a protocol stack (`rustls::ClientConfig::builder`).
#[derive(Debug)]
pub struct ProtocolEntry {
    pub krate: String,
    pub pattern: Regex,
    pub name: String,
    /// CycloneDX `protocolProperties.type`.
    pub kind: String,
    /// version -> feature of the protocol crate that enables it ("" = always).
    pub versions: BTreeMap<String, String>,
    /// Names of the protocol crate's statics that are cipher suites, and key-exchange groups.
    pub suites: Regex,
    pub groups: Regex,
    /// Of the statics `suites` matches, those that are no suite (rustls's `_INTERNAL` halves).
    pub not_suites: Option<Regex>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UseEntry {
    pub function: String,
    pub methods: Vec<String>,
    #[serde(default)]
    pub primitives: Vec<String>,
}

#[derive(Debug)]
pub struct Kb {
    pub version: String,
    pub crates: Vec<CrateEntry>,
    pub types: Vec<TypeEntry>,
    pub statics: Vec<PatternEntry>,
    pub fns: Vec<PatternEntry>,
    pub uses: Vec<UseEntry>,
    pub protocols: Vec<ProtocolEntry>,
    pub roles: Vec<RoleEntry>,
    pub sources: Vec<SourceEntry>,
    pub passthroughs: Vec<PassthroughEntry>,
    /// Random generators built from a seed (`StdRng::seed_from_u64(42)`): their output is as
    /// predictable as the seed. `kind` is unused.
    pub seeded: Vec<SourceEntry>,
    pub produces: Vec<ProducesEntry>,
    pub operations: Vec<OperationEntry>,
    pub boundaries: Vec<BoundaryEntry>,
    pub enums: Vec<EnumEntry>,
    pub parts: Vec<PartEntry>,
    /// Calls into a crypto package that are no operation and set up no asset (`[[aside]]`).
    pub asides: Vec<AsideEntry>,
    /// The NIST security strength categories the knowledge base states (`[[quantum]]`).
    pub quantum: Vec<QuantumEntry>,
    /// The functions at fault in advisories that name none (`[[advisory]]`).
    pub advisories: Vec<AdvisoryEntry>,
    /// What packages offer in place of what a quantum computer breaks (`[[offer]]`).
    pub offers: Vec<OfferEntry>,
    results: ResultsRaw,
    hybrid: HybridRaw,
    purpose: PurposeRaw,
    sinks: Vec<SinkEntry>,
    /// Packages without `[[crate]]` entries that are cryptographic although their metadata does
    /// not say so (age-core), and crypto-adjacent helpers whose metadata says cryptography.
    pub unmodelled_crypto: Vec<String>,
    pub unmodelled_support: Vec<String>,
    /// Types of modelled crates that compute no cryptography (rand's `SmallRng`), by name.
    pub not_crypto: Vec<String>,
    /// Method names that say nothing about cryptography without a modelled type to scope them
    /// (`write`, `finish`), and of those the steps of a computation (`update`).
    pub generic_methods: Vec<String>,
    pub steps: Vec<String>,
    /// Traits whose methods are steps of a stream (`io::Read`, `io::Write`), by defining path.
    pub step_traits: Vec<String>,
    /// Crypto packages without entries whose own calls are no operations: wrappers of a
    /// modelled protocol crate (tokio-rustls) and types and parsers of PKI data.
    pub relays: Vec<String>,
    /// Packages whose APIs draw from the generator they are given (rand's `shuffle`).
    pub draws: Vec<String>,
    /// Modes of operation over a block cipher, whose keystream is the block cipher's (ctr).
    pub block_modes: Vec<String>,
    /// Packages whose types' `Default` values are constants (generic-array).
    pub fixed_defaults: Vec<String>,
    /// Methods of a crypto crate's types that return the descriptor a value was made with
    /// (ring's `key.algorithm()`).
    pub algorithm_getters: Vec<String>,
    /// Functions of the standard library that hand back the integer they are given, wrapped
    /// or unwrapped (`NonZeroU32::new(100_000).unwrap()`), by their paths: a parameter a call
    /// gives by its value is read through them.
    pub value_passes: Vec<String>,
    /// Methods that output what a key derivation's expansion made (ring's `Okm::fill`), whose
    /// length descriptor, given at the expansion, names the algorithm.
    pub output_steps: Vec<String>,
    /// Methods that write every byte of the buffers they are given by `&mut`, or fail (random
    /// fills: `fill_bytes`, `getrandom`), and the endings of random generators' type names
    /// (`Rng`): the driver's (`RCBOM_SEMANTICS`).
    pub buffer_fills: Vec<String>,
    pub generator_suffixes: Vec<String>,
    /// Packages that are not cryptographic whose APIs run a crypto package's operation for
    /// their caller (uuid's `Uuid::new_v4` draws from a random generator): the calls their code
    /// makes into the crypto set are cited at the caller's call into them too, as the standard
    /// library's are. Layer 1 does not list them; the driver's (`RCBOM_SEMANTICS`).
    pub wrappers: Vec<String>,
    /// Every word of the data's values, as a crate would be named (`crypto-bigint` is
    /// `crypto_bigint`): `names_crate`.
    words: std::collections::HashSet<String>,
    /// The crates of the build being analysed, by name: the package each one comes from. Set
    /// once per run (`bind_crates`); crate names alone are ambiguous (the package md-5's
    /// library is named `md5`, like the package md5's).
    crate_packages: std::sync::RwLock<std::collections::HashMap<String, String>>,
    /// The version of each crate of the build, by name and `StableCrateId` (two versions of sha2
    /// are two crates named `sha2`): what an entry's `versions` is read against. Set with
    /// `crate_packages`.
    crate_versions: std::sync::RwLock<std::collections::HashMap<(String, String), semver::Version>>,
    /// The crates of the build that are crypto packages without `[[crate]]` entries, by name and
    /// `StableCrateId`, and the program's own crates. Set with `crate_packages`.
    unmodelled_crates: std::sync::RwLock<std::collections::HashSet<(String, String)>>,
    local_crates: std::sync::RwLock<std::collections::HashSet<(String, String)>>,
}

/// `cryptoFunctions` values CycloneDX 1.7 accepts.
const FUNCTIONS: &[&str] = &[
    "generate",
    "keygen",
    "encrypt",
    "decrypt",
    "digest",
    "tag",
    "keyderive",
    "sign",
    "verify",
    "encapsulate",
    "decapsulate",
    "other",
    "unknown",
];
/// `primitive` values CycloneDX 1.7 accepts.
const PRIMITIVES: &[&str] = &[
    "drbg",
    "mac",
    "block-cipher",
    "stream-cipher",
    "signature",
    "hash",
    "pke",
    "xof",
    "kdf",
    "key-agree",
    "kem",
    "ae",
    "combiner",
    "key-wrap",
    "other",
    "unknown",
];

/// `algorithmFamily` values CycloneDX 1.7 accepts (the enum of `cryptography-defs.schema.json`,
/// which lags the registry: it has no `TLS-PRF`).
static FAMILY_ENUM: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    let schema: serde_json::Value =
        serde_json::from_str(REGISTRY_SCHEMA).expect("cryptography-defs.schema.json");
    schema["definitions"]["algorithmFamiliesEnum"]["enum"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f.as_str().map(str::to_string))
        .collect()
});

/// The keys whose values are not names of crates, packages or paths, nor patterns over them
/// (`Kb::names_crate`): prose, method names, what a call does, version requirements.
const NOT_NAMES: [&str; 13] = [
    "why",
    "note",
    "because",
    "unresolved",
    "methods",
    "functions",
    "generic_methods",
    "steps",
    "algorithm_getters",
    "output_steps",
    "buffer_fills",
    "generator_suffixes",
    "versions",
];

/// Can `algorithmFamily` say this family? A registry family the 1.7 enum lacks (`TLS-PRF`)
/// cannot: the field is optional, and the family goes in a property instead.
pub fn in_family_enum(family: &str) -> bool {
    FAMILY_ENUM.iter().any(|f| f == family)
}

/// Whether a version range of the knowledge base covers a version of a build. A pre-release is
/// taken as the release it leads to (`0.10.0-rc.18` is in `>=0.9, <0.11`; `0.11.0-rc.1` is not):
/// semver's own matching leaves every pre-release out of a range that names none, and crates
/// are built against release candidates for months (ssh-key's of rsa, argon2 and blake2).
pub fn covers(req: &semver::VersionReq, version: &semver::Version) -> bool {
    req.matches(version)
        || (!version.pre.is_empty()
            && req.matches(&semver::Version::new(
                version.major,
                version.minor,
                version.patch,
            )))
}

fn de_req<'de, D: serde::Deserializer<'de>>(d: D) -> Result<semver::VersionReq, D::Error> {
    let s = String::deserialize(d)?;
    semver::VersionReq::parse(&s).map_err(serde::de::Error::custom)
}

fn de_opt_version<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<semver::Version>, D::Error> {
    let s = String::deserialize(d)?;
    semver::Version::parse(&s)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

fn de_opt_req<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<semver::VersionReq>, D::Error> {
    let s = String::deserialize(d)?;
    semver::VersionReq::parse(&s)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

/// Is a word one of those listed? (`Kb::lists` is for packages, and compares crates' names.)
fn among(words: &[String], word: &str) -> bool {
    words.iter().any(|w| w == word)
}

impl Kb {
    pub fn seed() -> Result<Kb> {
        Kb::parse(SEED).context("parsing the built-in knowledge base")
    }

    pub fn parse(text: &str) -> Result<Kb> {
        let raw: Raw = toml::from_str(text)?;
        let pat = |s: &str| Regex::new(s).with_context(|| format!("bad regex {s:?}"));
        let kb = Kb {
            version: raw.version,
            crates: raw.crates,
            types: raw.types,
            statics: raw
                .statics
                .into_iter()
                .map(|s| {
                    Ok(PatternEntry {
                        krates: s.krate.into_vec(),
                        pattern: pat(&s.name)?,
                        module: s.module.as_deref().map(pat).transpose()?,
                        self_type: None,
                        params: BTreeMap::new(),
                        asset_by_method: s.asset_by_method,
                        versions: s.versions,
                        algo: s.algo,
                    })
                })
                .collect::<Result<_>>()?,
            fns: raw
                .fns
                .into_iter()
                .map(|s| {
                    Ok(PatternEntry {
                        krates: s.krate.into_vec(),
                        pattern: pat(&s.path)?,
                        module: s.module.as_deref().map(pat).transpose()?,
                        self_type: s.self_type,
                        params: s.params,
                        asset_by_method: BTreeMap::new(),
                        versions: s.versions,
                        algo: s.algo,
                    })
                })
                .collect::<Result<_>>()?,
            uses: raw.uses,
            protocols: raw
                .protocols
                .into_iter()
                .map(|p| {
                    Ok(ProtocolEntry {
                        krate: p.krate,
                        pattern: pat(&p.path)?,
                        name: p.name,
                        kind: p.kind,
                        versions: p.versions,
                        suites: pat(&p.suites)?,
                        groups: pat(&p.groups)?,
                        not_suites: p.not_suites.as_deref().map(pat).transpose()?,
                    })
                })
                .collect::<Result<_>>()?,
            roles: raw
                .roles
                .into_iter()
                .map(|r| {
                    let args = r
                        .args
                        .into_iter()
                        .map(|(k, v)| {
                            Ok((
                                k.parse::<usize>()
                                    .with_context(|| format!("role index {k:?}"))?,
                                v,
                            ))
                        })
                        .collect::<Result<_>>()?;
                    Ok(RoleEntry {
                        pattern: pat(&r.path)?,
                        args,
                    })
                })
                .collect::<Result<_>>()?,
            sources: raw
                .sources
                .into_iter()
                .map(|s| {
                    Ok(SourceEntry {
                        kind: s.kind,
                        pattern: pat(&s.path)?,
                    })
                })
                .collect::<Result<_>>()?,
            passthroughs: raw
                .passthroughs
                .into_iter()
                .map(|p| {
                    Ok(PassthroughEntry {
                        pattern: pat(&p.path)?,
                        args: p.args,
                    })
                })
                .collect::<Result<_>>()?,
            produces: raw
                .produces
                .into_iter()
                .map(|p| {
                    Ok(ProducesEntry {
                        pattern: pat(&p.path)?,
                        role: p.role,
                        method: p.method,
                    })
                })
                .collect::<Result<_>>()?,
            seeded: raw
                .seeded
                .into_iter()
                .map(|s| {
                    Ok(SourceEntry {
                        kind: s.kind,
                        pattern: pat(&s.path)?,
                    })
                })
                .collect::<Result<_>>()?,
            operations: raw
                .operations
                .into_iter()
                .map(|o| {
                    Ok(OperationEntry {
                        krates: o.krate.into_vec(),
                        pattern: pat(&o.path)?,
                        primitive: o.primitive,
                        function: o.function,
                        algorithm: o.algorithm,
                        self_type: o.self_type,
                        setup: o.setup,
                        shared: o.shared,
                        versions: o.versions,
                    })
                })
                .collect::<Result<_>>()?,
            boundaries: raw
                .boundaries
                .into_iter()
                .map(|b| {
                    Ok(BoundaryEntry {
                        pattern: Regex::new(&b.path)
                            .with_context(|| format!("[[boundary]] path {:?}", b.path))?,
                        krate: b.krate,
                        function: b.function,
                        algorithm: b.algorithm,
                        key: b.key,
                        off_by: b
                            .off_by
                            .as_deref()
                            .map(Regex::new)
                            .transpose()
                            .with_context(|| format!("[[boundary]] off_by {:?}", b.off_by))?,
                        enumeration: b.enumeration,
                    })
                })
                .collect::<Result<_>>()?,
            enums: raw
                .enums
                .into_iter()
                .map(|e| EnumEntry {
                    krate: e.krate,
                    name: e.name,
                    variants: e.variants,
                })
                .collect(),
            parts: raw.parts,
            asides: raw
                .asides
                .into_iter()
                .map(|a| {
                    Ok(AsideEntry {
                        name: a.name,
                        why: a.why,
                        traits: a.traits,
                        implements: a.implements,
                        krate: a.krate,
                        pattern: a
                            .path
                            .as_deref()
                            .map(Regex::new)
                            .transpose()
                            .with_context(|| format!("[[aside]] {:?}", a.path))?,
                    })
                })
                .collect::<Result<_>>()?,
            quantum: raw
                .quantum
                .into_iter()
                .map(|q| {
                    if q.category > 5 {
                        bail!(
                            "[[quantum]] {:?}: category {} is none of 0 to 5",
                            q.family,
                            q.category
                        );
                    }
                    Ok(QuantumEntry {
                        families: q.family,
                        pattern: q
                            .name
                            .as_deref()
                            .map(Regex::new)
                            .transpose()
                            .with_context(|| format!("[[quantum]] {:?}", q.name))?,
                        category: q.category,
                        because: q.because,
                    })
                })
                .collect::<Result<_>>()?,
            advisories: raw.advisories,
            offers: raw.offers,
            results: raw.results,
            hybrid: raw.hybrid,
            purpose: raw.purpose,
            sinks: raw.sinks,
            unmodelled_crypto: raw.unmodelled.crypto,
            unmodelled_support: raw.unmodelled.support,
            not_crypto: raw.unmodelled.not_crypto,
            generic_methods: raw.unmodelled.generic_methods,
            steps: raw.unmodelled.steps,
            step_traits: raw.unmodelled.step_traits,
            relays: raw.unmodelled.relays,
            draws: raw.semantics.draws,
            block_modes: raw.semantics.block_modes,
            fixed_defaults: raw.semantics.fixed_defaults,
            algorithm_getters: raw.semantics.algorithm_getters,
            value_passes: raw.semantics.value_passes,
            output_steps: raw.semantics.output_steps,
            buffer_fills: raw.semantics.buffer_fills,
            generator_suffixes: raw.semantics.generator_suffixes,
            wrappers: raw.semantics.wrappers,
            words: {
                fn words(v: &toml::Value, out: &mut std::collections::HashSet<String>) {
                    // (a pattern's escape is no part of the word after it: `\bwebpki::`)
                    static WORD: std::sync::LazyLock<(Regex, Regex)> =
                        std::sync::LazyLock::new(|| {
                            (
                                Regex::new(r"\\.").unwrap(),
                                Regex::new(r"[A-Za-z_][A-Za-z0-9_-]*").unwrap(),
                            )
                        });
                    match v {
                        toml::Value::String(s) => out.extend(
                            WORD.1
                                .find_iter(&WORD.0.replace_all(s, " "))
                                .map(|w| w.as_str().trim_matches('-').replace('-', "_")),
                        ),
                        toml::Value::Array(a) => a.iter().for_each(|x| words(x, out)),
                        // (but what is said in prose, and the names of methods and of what a
                        // call does, which no crate's name is compared with: a crate `wrap`
                        // is not AES-KW's method)
                        toml::Value::Table(t) => t
                            .iter()
                            .filter(|(k, _)| !NOT_NAMES.contains(&k.as_str()))
                            .for_each(|(_, x)| words(x, out)),
                        _ => {}
                    }
                }
                let mut out = Default::default();
                words(&toml::from_str::<toml::Value>(text)?, &mut out);
                out
            },
            crate_packages: Default::default(),
            crate_versions: Default::default(),
            unmodelled_crates: Default::default(),
            local_crates: Default::default(),
        };
        kb.validate()?;
        Ok(kb)
    }

    fn validate(&self) -> Result<()> {
        // a `[[type]]` module restriction is matched later, by path; it must compile now, and
        // have the groups the entry's parameters read
        for t in &self.types {
            let groups = match &t.module {
                Some(m) => Regex::new(m)
                    .with_context(|| format!("[[type]] {}: module {m:?}", t.name))?
                    .captures_len(),
                None => 0,
            };
            if let Some(n) = t
                .params
                .values()
                .filter_map(|p| p.group)
                .find(|n| *n >= groups)
            {
                bail!("[[type]] {}: no capture group {n} in its `module`", t.name);
            }
        }
        for kind in &self.hybrid.idle {
            if !self.asides.iter().any(|a| a.name == *kind) {
                bail!("[hybrid] idle: no [[aside]] is named {kind:?}");
            }
        }
        for f in &self.fns {
            if f.module.is_some() && f.self_type.is_none() {
                bail!(
                    "{}: a [[fn]] `module` is its `self_type`'s; without one, `path` says where the function is",
                    f.algo.asset
                );
            }
            let groups = f.module.as_ref().unwrap_or(&f.pattern).captures_len();
            if let Some(n) = f
                .params
                .values()
                .filter_map(|p| p.group)
                .find(|n| *n >= groups)
            {
                bail!(
                    "{}: no capture group {n} in the regex that places {:?}",
                    f.algo.asset,
                    f.pattern.as_str()
                );
            }
        }
        for b in &self.boundaries {
            if !self.enums.iter().any(|e| e.name == b.enumeration) {
                bail!("[[boundary]] {}: no [[enum]] {}", b.pattern, b.enumeration);
            }
            if !FUNCTIONS.contains(&b.function.as_str()) {
                bail!(
                    "[[boundary]] {}: use {:?} is not a CycloneDX value",
                    b.pattern,
                    b.function
                );
            }
        }
        let algos = self
            .types
            .iter()
            .map(|t| &t.algo)
            .chain(self.statics.iter().map(|s| &s.algo))
            .chain(self.fns.iter().map(|f| &f.algo))
            .chain(
                self.enums
                    .iter()
                    .flat_map(|e| e.variants.values().map(|v| &v.algo)),
            )
            .chain(self.parts.iter().map(|p| &p.algo));
        for a in algos {
            // a family of the 1.7 enum, or one the registry has added since (written as a
            // property); key material has no algorithmProperties, its family is a property
            // a random generator the registry has no family for (`OS-RNG`) names none
            let unnamed_drbg = a.primitive == "drbg" && a.family.is_empty();
            // an algorithm the registry has no name for at all is its own family (`X-Wing`)
            let own = a.family == a.asset && !registry::valid(&a.asset);
            if a.material.is_none()
                && !unnamed_drbg
                && !own
                && !in_family_enum(&a.family)
                && !registry::family(&a.family)
            {
                bail!(
                    "{}: algorithm family {:?} is neither a CycloneDX 1.7 algorithmFamily nor \
                     a Cryptography Registry family, nor the name of an algorithm the registry \
                     has none for",
                    a.asset,
                    a.family
                );
            }
            if !PRIMITIVES.contains(&a.primitive.as_str()) {
                bail!(
                    "{}: primitive {:?} is not a CycloneDX value",
                    a.asset,
                    a.primitive
                );
            }
            for f in &a.functions {
                if !FUNCTIONS.contains(&f.as_str()) {
                    bail!("{}: cryptoFunction {f:?} is not a CycloneDX value", a.asset);
                }
            }
            // what a `[[fn]]` call does (`use = "keygen"`) is a cryptoFunction too
            if let Some(u) = &a.implied_use
                && !FUNCTIONS.contains(&u.as_str())
            {
                bail!("{}: use {u:?} is not a CycloneDX cryptoFunction", a.asset);
            }
        }
        for f in &self.fns {
            if f.params.values().any(|p| p.required) {
                bail!(
                    "{}: `required` is for [[type]] parameters; a [[fn]] entry names its asset whatever resolves",
                    f.algo.asset
                );
            }
        }
        for t in &self.types {
            if t.params.values().any(|p| p.value.is_some()) {
                bail!(
                    "{}: a fixed `value` is for [[fn]] parameters (a constructor's defaults)",
                    t.algo.asset
                );
            }
        }
        // the asset templates of each family: a parameter a part reads, or a call fixes, is not
        // one of its name
        let templates = |family: &str| -> Vec<&str> {
            self.types
                .iter()
                .map(|t| &t.algo)
                .chain(self.fns.iter().map(|f| &f.algo))
                .filter(|a| a.family == family)
                .map(|a| a.asset.as_str())
                .collect()
        };
        // (or of an asset an entry names: Ed25519, whose family EdDSA has Ed448 too)
        let named = |asset: &str| {
            self.types
                .iter()
                .map(|t| &t.algo)
                .chain(self.fns.iter().map(|f| &f.algo))
                .chain(self.statics.iter().map(|s| &s.algo))
                .any(|a| a.asset == asset)
        };
        for p in &self.parts {
            if templates(&p.of).is_empty() && !named(&p.of) {
                bail!(
                    "[[part]] {}: no entry of family or asset {:?}",
                    p.algo.asset,
                    p.of
                );
            }
            if p.params.values().any(|q| q.from.is_none()) {
                bail!(
                    "[[part]] {}: a parameter is read `from` the outer asset's",
                    p.algo.asset
                );
            }
        }
        for a in self
            .types
            .iter()
            .map(|t| &t.algo)
            .chain(self.fns.iter().map(|f| &f.algo))
        {
            for k in a
                .fixed
                .keys()
                .chain(a.call_params.values().flat_map(|m| m.keys()))
            {
                if templates(&a.family)
                    .iter()
                    .any(|t| t.contains(&format!("{{{k}}}")))
                {
                    bail!(
                        "{}: parameter {k:?} is part of a name of its family",
                        a.asset
                    );
                }
            }
        }
        let p = &self.purpose;
        let primitives = [&p.protects, &p.encrypts, &p.authenticates, &p.derives];
        for w in primitives
            .into_iter()
            .flatten()
            .chain(self.sinks.iter().flat_map(|s| &s.of))
        {
            if !PRIMITIVES.contains(&w.as_str()) {
                anyhow::bail!("[purpose]: `{w}` is not a primitive");
            }
        }
        if let Some(w) = p
            .functions
            .iter()
            .find(|w| !FUNCTIONS.contains(&w.as_str()))
        {
            anyhow::bail!("[purpose]: `{w}` is not a function");
        }
        for o in &self.offers {
            if let Some(w) = o.of.iter().find(|w| !PRIMITIVES.contains(&w.as_str())) {
                bail!("[[offer]] {}: `{w}` is not a primitive", o.package);
            }
            let has = o.since.is_some() && o.step.is_some() && !o.on.is_empty();
            if has == o.waits.is_some()
                || o.negotiated != o.done.is_some()
                || o.feature.is_some() != o.enable.is_some()
            {
                bail!(
                    "[[offer]] {}: it has `since`, `on` and `step`, with `done` where it is \
                     `negotiated` and `enable` where it takes a `feature`, or `waits` alone",
                    o.package
                );
            }
        }
        for u in &self.uses {
            if !FUNCTIONS.contains(&u.function.as_str()) {
                bail!("use {:?} is not a CycloneDX cryptoFunction", u.function);
            }
        }
        for o in &self.operations {
            // `encrypt or decrypt`: a call that does either (`apply_keystream`)
            if !o.function.split(" or ").all(|f| FUNCTIONS.contains(&f)) {
                bail!(
                    "[[operation]] {}: use {:?} is not a CycloneDX cryptoFunction",
                    o.pattern,
                    o.function
                );
            }
            if !PRIMITIVES.contains(&o.primitive.as_str()) {
                bail!(
                    "[[operation]] {}: primitive {:?} is not a CycloneDX value",
                    o.pattern,
                    o.primitive
                );
            }
        }
        let known: Vec<String> = self.crates.iter().map(|c| c.crate_name()).collect();
        let entry_crates = self
            .types
            .iter()
            .map(|t| &t.krate)
            .chain(self.statics.iter().flat_map(|s| &s.krates))
            .chain(self.fns.iter().flat_map(|f| &f.krates))
            .chain(self.protocols.iter().map(|p| &p.krate))
            .chain(self.operations.iter().flat_map(|o| &o.krates));
        for k in entry_crates {
            if !known.contains(k) {
                bail!("entry for crate {k:?}, which has no [[crate]] entry");
            }
        }
        Ok(())
    }

    pub fn crate_by_package(
        &self,
        package: &str,
        version: &semver::Version,
    ) -> Option<&CrateEntry> {
        self.crates
            .iter()
            .find(|c| c.package == package && covers(&c.versions, version))
    }

    /// The `[[crate]]` entry of a crate of the build, any version. Once the build's crates are
    /// bound (`bind_crates`), by the package the crate comes from; before, by the crate name the
    /// entry's package would have.
    pub fn crate_by_name(&self, crate_name: &str) -> Option<&CrateEntry> {
        let bound = self
            .crate_packages
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if bound.is_empty() {
            return self.crates.iter().find(|c| c.crate_name() == crate_name);
        }
        let package = bound.get(crate_name)?;
        self.crates.iter().find(|c| &c.package == package)
    }

    /// Records the package each crate of the build comes from (crate name -> package name).
    pub fn bind_crates(&self, crates: std::collections::HashMap<String, String>) {
        *self
            .crate_packages
            .write()
            .unwrap_or_else(|e| e.into_inner()) = crates;
    }

    /// Records the version of each crate of the build (name and `StableCrateId` -> version).
    pub fn bind_versions(
        &self,
        versions: std::collections::HashMap<(String, String), semver::Version>,
    ) {
        *self
            .crate_versions
            .write()
            .unwrap_or_else(|e| e.into_inner()) = versions;
    }

    /// Records which crates of the build are crypto packages the knowledge base has no entries
    /// for, and which are the program's own (each by name and `StableCrateId`).
    pub fn bind_layers(
        &self,
        unmodelled: std::collections::HashSet<(String, String)>,
        local: std::collections::HashSet<(String, String)>,
    ) {
        *self
            .unmodelled_crates
            .write()
            .unwrap_or_else(|e| e.into_inner()) = unmodelled;
        *self.local_crates.write().unwrap_or_else(|e| e.into_inner()) = local;
    }

    /// Is a type of this crate, when no `[[type]]` entry names it, an algorithm of its own that
    /// the knowledge base cannot name, and not a wrapper to look through for the algorithm of
    /// a call made on it? A crypto package's is: one without entries (`cmac::Cmac<Aes128>` is
    /// no AES-128 block cipher), or an algorithm or protocol crate's in any version
    /// (`rsa::pkcs1v15::SigningKey<Sha256>` of a version not covered is no SHA-256 hash). The
    /// trait crates' wrappers (`digest::core_api::CoreWrapper<T>`, `cipher::
    /// StreamCipherCoreWrapper<T>`, `digest::CtOutput<T>`), the standard library's and the
    /// program's own types are looked through.
    pub fn opaque(&self, name: &str, stable_id: &str) -> bool {
        let key = (name.to_string(), stable_id.to_string());
        if self
            .local_crates
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&key)
        {
            return false;
        }
        self.unmodelled_crates
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&key)
            || self
                .crate_by_name(name)
                .is_some_and(|c| c.role != Role::Trait)
    }

    /// Does an entry restricted to `versions` hold for this crate of the build? One without a
    /// restriction holds for every version its `[[crate]]` entry covers. A crate known by its
    /// name only (`stable_id` empty: a call in an origin tree) is every crate of the build so
    /// named: the entry holds when it does for each of them, so that two generations of one
    /// crate in a build never lend each other's entries. Before a build is bound (the verifier,
    /// which reads names in source text), every entry holds.
    pub fn applies(
        &self,
        versions: Option<&semver::VersionReq>,
        name: &str,
        stable_id: &str,
    ) -> bool {
        let Some(req) = versions else {
            return true;
        };
        let bound = self
            .crate_versions
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if bound.is_empty() {
            return true;
        }
        if !stable_id.is_empty() {
            return bound
                .get(&(name.to_string(), stable_id.to_string()))
                .is_some_and(|v| covers(req, v));
        }
        let mut named = bound.iter().filter(|((n, _), _)| n == name).peekable();
        named.peek().is_some() && named.all(|(_, v)| covers(req, v))
    }

    /// Is a package without a `[[crate]]` entry cryptographic, from its `Cargo.toml` metadata:
    /// a `cryptography` category or a crypto keyword, or the `[unmodelled]` crypto list (for
    /// packages whose metadata says nothing), or a name that names an algorithm of the
    /// Cryptography Registry (`blake2b_simd`)? Among those, encodings, parsers, memory wipers
    /// and the `[unmodelled]` support list are support crates; the list never makes a package
    /// cryptographic by itself.
    pub fn unmodelled(
        &self,
        package: &str,
        categories: &[String],
        keywords: &[String],
    ) -> Option<Unmodelled> {
        if self.unmodelled_crypto.iter().any(|p| p == package) {
            return Some(Unmodelled::Crypto);
        }
        // (crates.io's category and keyword slugs are case-insensitive: `Cryptography`, `Crypto`)
        let crypto = categories
            .iter()
            .any(|c| c.eq_ignore_ascii_case("cryptography"))
            || keywords.iter().any(|k| {
                matches!(
                    k.to_ascii_lowercase().as_str(),
                    "crypto" | "cryptography" | "encryption" | "tls" | "certificate" | "x509"
                )
            });
        // (or, when it says nothing of what it is, no category at all, its name names an
        // algorithm of the Cryptography Registry: `blake2b_simd`, `sha1_smol`, `rust-argon2`; a
        // web framework named `seed` says what it is)
        if !crypto && !(categories.is_empty() && registry::names_algorithm(package)) {
            return None;
        }
        let support = self.unmodelled_support.iter().any(|p| p == package)
            || categories.iter().any(|c| {
                matches!(
                    c.to_ascii_lowercase().as_str(),
                    "encoding" | "parser-implementations" | "memory-management"
                )
            });
        Some(if support {
            Unmodelled::Support
        } else {
            Unmodelled::Crypto
        })
    }

    /// Does a method name say nothing about cryptography without a modelled type to scope it
    /// (`[unmodelled]`'s `generic_methods`: a `write` is a hash update on a `Sha256` but plain
    /// output on age's `ArmoredWriter`)?
    pub fn generic_method(&self, method: &str) -> bool {
        self.generic_methods.iter().any(|m| m == method)
    }

    /// Is a method name a step of a computation, no operation even on a modelled crate's type
    /// (`[unmodelled]`'s `steps`; R8.2: `Digest::update`, md5's `consume`)?
    pub fn step(&self, method: &str) -> bool {
        self.steps.iter().any(|m| m == method)
    }

    /// Is a method of this trait (its defining path) a step of a stream (`[unmodelled]`'s
    /// `step_traits`: reading from or writing into it)?
    pub fn step_trait(&self, trait_path: Option<&str>) -> bool {
        trait_path.is_some_and(|t| self.step_traits.iter().any(|x| x == t))
    }

    /// The functions at fault in an advisory that names none, for a version of its package.
    pub fn advisory(&self, id: &str, version: &semver::Version) -> Option<&AdvisoryEntry> {
        self.advisories
            .iter()
            .find(|a| a.id == id && covers(&a.versions, version))
    }

    /// The NIST security strength category the knowledge base states for an algorithm of
    /// `family` named `name` (`[[quantum]]`), with where it is stated. None where it states
    /// none: that is not category 0.
    pub fn quantum_category(&self, family: &str, name: &str) -> Option<&QuantumEntry> {
        self.quantum.iter().find(|q| {
            q.families.iter().any(|f| f == family)
                && q.pattern.as_ref().is_none_or(|p| p.is_match(name))
        })
    }

    /// Does an algorithm of the primitive mix all it is given, so that who lacks one part of it
    /// knows nothing of the result (`[hybrid] by`)?
    pub fn mixes(&self, primitive: &str) -> bool {
        self.hybrid.by.iter().any(|p| p == primitive)
    }

    /// Is a call that needs no occurrence for this reason (an `[[aside]]` kind) no use of a secret
    /// that is given to it (`[hybrid] idle`)?
    pub fn idle(&self, aside: &str) -> bool {
        self.hybrid.idle.iter().any(|n| n == aside)
    }

    /// The `[[aside]]` a call is: of a method of one of its traits, of a function of a type
    /// implementing one of its `implements` (`implemented`: the traits of those the call's own
    /// type implements), or of its crate at a path it names (`path`: inside the crate, generic
    /// arguments removed).
    pub fn aside(
        &self,
        krate: &str,
        path: &str,
        trait_path: Option<&str>,
        implemented: &[String],
    ) -> Option<&AsideEntry> {
        self.asides.iter().find(|a| {
            trait_path.is_some_and(|t| a.traits.iter().any(|x| x == t))
                || a.implements.iter().any(|x| implemented.contains(x))
                || (a.krate.iter().any(|k| k.replace('-', "_") == krate)
                    && a.pattern.as_ref().is_some_and(|p| p.is_match(path)))
        })
    }

    /// Is the crate (by its rustc name) a crypto package whose own calls are no operations
    /// (`[unmodelled]`'s `relays`)?
    pub fn relay(&self, krate: &str) -> bool {
        Self::lists(&self.relays, krate)
    }

    /// What the driver takes from `[semantics]` (`RCBOM_SEMANTICS`): one `key=a,b` per line.
    pub fn driver_semantics(&self) -> String {
        let wrappers: Vec<String> = self.wrappers.iter().map(|w| w.replace('-', "_")).collect();
        // (the traits whose implementors the asides ask for: the driver reads the impls)
        let mut implements: Vec<&str> = self
            .asides
            .iter()
            .flat_map(|a| a.implements.iter().map(String::as_str))
            .collect();
        implements.sort();
        implements.dedup();
        let mut of: Vec<&str> = self
            .uses
            .iter()
            .filter(|u| self.results.of.contains(&u.function))
            .flat_map(|u| u.methods.iter().map(String::as_str))
            .chain(self.results.makes.iter().map(String::as_str))
            .collect();
        of.sort();
        of.dedup();
        let mut hides: Vec<&str> = self
            .uses
            .iter()
            .filter(|u| self.results.hides.contains(&u.function))
            .flat_map(|u| &u.methods)
            .map(String::as_str)
            .filter(|m| !of.contains(m))
            .collect();
        hides.sort();
        hides.dedup();
        // (what takes a secret: every hash, MAC and key derivation but the exchanges)
        let named = |f: &'static str| {
            let of = self.uses.iter().filter(move |u| u.function == f);
            of.flat_map(|u| &u.methods).map(String::as_str)
        };
        let h = &self.hybrid;
        let mut mixes: Vec<&str> = ["digest", "tag", "keyderive"]
            .into_iter()
            .flat_map(named)
            .filter(|m| !h.agrees.iter().any(|a| a == m))
            .chain(h.absorbs.iter().map(String::as_str))
            .collect();
        mixes.sort();
        mixes.dedup();
        let hybrid = [
            (
                "encapsulates",
                named("encapsulate").collect::<Vec<_>>().join(","),
            ),
            (
                "decapsulates",
                named("decapsulate").collect::<Vec<_>>().join(","),
            ),
            ("mixes", mixes.join(",")),
            ("agrees", h.agrees.join(",")),
            ("secret_first", h.secret_first.join(",")),
            ("secret_second", h.secret_second.join(",")),
            ("absorbs", h.absorbs.join(",")),
            ("keeps", h.keeps.join(",")),
            ("passes", h.passes.join(",")),
            ("views", h.views.join(",")),
            ("appends", h.appends.join(",")),
            ("copies", h.copies.join(",")),
            ("clears", h.clears.join(",")),
        ];
        let hybrid = hybrid.map(|(k, v)| format!("hybrid_{k}={v}\n")).concat();
        format!(
            "fills={}\ngenerators={}\nwrappers={}\nimplements={}\nresults_of={}\n\
             results_effects={}\nresults_ends={}\nresults_keyed={}\nresults_named={}\n\
             results_reads={}\nresults_containers={}\nresults_sets={}\nresults_keys={}\n\
             results_finds={}\nresults_apart={}\nresults_errors={}\nresults_hides={}\n\
             results_carries={}\nresults_texts={}\nresults_passes={}\nresults_encodes={}\n\
             results_objects={}\n{hybrid}",
            self.buffer_fills.join(","),
            self.generator_suffixes.join(","),
            wrappers.join(","),
            implements.join(","),
            of.join(","),
            self.results.effects.join(","),
            self.results.ends.join(","),
            self.results.keyed.join(","),
            self.results.named.join(","),
            self.results.reads.join(","),
            self.results.containers.join(","),
            self.results.sets.join(","),
            self.results.keys.join(","),
            self.results.finds.join(","),
            self.results.apart.join(","),
            self.results.errors.join(","),
            hides.join(","),
            self.results.carries.join(","),
            self.results.texts.join(","),
            self.results.passes.join(","),
            self.results.encodes.join(","),
            self.results.objects.join(",")
        )
    }

    /// Whether the data may name this crate (by its rustc name, or its package's): whether
    /// any of its values holds the name as a word, in an entry's crates, a list of packages, a
    /// path or a pattern. A crate it cannot name is one nothing here is compared with: the
    /// only crates whose names the facts may write with something more (`rcbom_facts::alias`,
    /// where two packages of a build share one).
    pub fn names_crate(&self, name: &str) -> bool {
        self.words.contains(&name.replace('-', "_"))
    }

    /// Is the crate (by its rustc name) one of the packages listed: `[semantics]`'s lists.
    pub fn lists(packages: &[String], krate: &str) -> bool {
        packages.iter().any(|p| p.replace('-', "_") == krate)
    }

    /// The boundary model of a call (`[[boundary]]`), by crate name and path inside it.
    pub fn boundary(&self, krate: &str, path: &str) -> Option<&BoundaryEntry> {
        self.boundaries
            .iter()
            .find(|b| b.krate == krate && b.pattern.is_match(path))
    }

    /// The `[[operation]]` entry of a callee: its crate name and its path inside the crate,
    /// generic arguments removed (`digest::Context::update`).
    pub fn operation(&self, krate: &str, path: &str) -> Option<&OperationEntry> {
        self.operation_of(krate, "", path)
    }

    /// [`Kb::operation`] for exactly one crate of the build (its name and `StableCrateId`):
    /// an entry restricted to some versions is read against that crate's.
    pub fn operation_of(
        &self,
        krate: &str,
        stable_id: &str,
        path: &str,
    ) -> Option<&OperationEntry> {
        self.operations.iter().find(|o| {
            o.krates.iter().any(|k| k == krate)
                && o.pattern.is_match(path)
                && self.applies(o.versions.as_ref(), krate, stable_id)
        })
    }

    /// Is the primitive there to protect, whatever is done with its result?
    pub fn protects(&self, primitive: &str) -> bool {
        among(&self.purpose.protects, primitive)
    }

    /// Do all the functions an operation may have (`encrypt or decrypt`) protect something?
    pub fn protects_by(&self, function: &str) -> bool {
        function
            .split(" or ")
            .all(|f| among(&self.purpose.functions, f))
    }

    /// Is a digest or a random number (`primitive`) that is the data of an operation of `on`
    /// only what it works on: any content is encrypted, and a random number that is signed is one
    /// of the message's? A digest that is signed stands for what was hashed.
    pub fn is_content(&self, primitive: &str, on: &str) -> bool {
        among(&self.purpose.encrypts, on)
            || primitive == "drbg" && among(&self.purpose.authenticates, on)
    }

    /// Is an operation there for security with what it makes: a key derivation that is not one
    /// for passwords, which may also make a public label?
    pub fn derives(&self, primitive: &str, family: &str) -> bool {
        among(&self.purpose.derives, primitive) && !among(&self.purpose.passwords, family)
    }

    /// The role (`key`, `nonce`) of argument `arg` of a function, by its path without generic
    /// arguments.
    pub fn role(&self, path: &str, arg: usize) -> Option<&str> {
        self.roles
            .iter()
            .filter(|r| r.pattern.is_match(path))
            .find_map(|r| r.args.get(&arg))
            .map(String::as_str)
    }

    /// What a digest or a random number (`primitive`) given to a function as argument `arg` is
    /// for, where the function says it by itself.
    pub fn sink(&self, path: &str, arg: usize, primitive: &str) -> Option<&SinkEntry> {
        self.sinks.iter().find(|s| {
            (s.args.is_empty() || s.args.contains(&arg))
                && (s.of.is_empty() || among(&s.of, primitive))
                && s.path.is_match(path)
        })
    }

    /// The use a call to `method` makes of an asset with `primitive`, if it is one. A method
    /// listed under several uses makes one of them, and the call alone does not say which:
    /// `apply_keystream` encrypts or decrypts (`encrypt or decrypt`).
    pub fn use_of(&self, method: &str, primitive: &str) -> Option<String> {
        let all: Vec<&str> = self
            .uses
            .iter()
            .filter(|u| {
                u.methods.iter().any(|m| m == method)
                    && (u.primitives.is_empty() || u.primitives.iter().any(|p| p == primitive))
            })
            .map(|u| u.function.as_str())
            .collect();
        (!all.is_empty()).then(|| all.join(" or "))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn names_the_crates_its_data_holds() {
        let kb = Kb::seed().unwrap();
        // an entry's crate, a list's package by its crate's name, a word of a pattern
        for n in [
            "sha2",
            "ring",
            "hyper_rustls",
            "hyper-rustls",
            "uuid",
            "crypto_bigint",
        ] {
            assert!(kb.names_crate(n), "{n}");
        }
        // crates nothing here is compared with
        for n in ["webpki", "rcgen", "wrap", "bitcoin_hashes"] {
            assert!(!kb.names_crate(n), "{n}");
        }
    }

    use super::*;

    #[test]
    fn a_category_only_where_one_is_stated() {
        let kb = Kb::seed().unwrap();
        let c = |family: &str, name: &str| kb.quantum_category(family, name).map(|q| q.category);
        // the reference primitives, and the block cipher under a mode
        assert_eq!(c("AES", "AES-128"), Some(1));
        assert_eq!(c("AES", "AES-192-CBC"), Some(3));
        assert_eq!(c("AES", "AES-256-GCM"), Some(5));
        assert_eq!(c("AES", "AES-256-GCM-SIV"), Some(5));
        assert_eq!(c("SHA-2", "SHA-256"), Some(2));
        assert_eq!(c("SHA-2", "SHA-512/256"), Some(2));
        assert_eq!(c("SHA-3", "SHA3-384"), Some(4));
        assert_eq!(c("SHA-2", "SHA-512"), Some(5));
        // below category 1, and quantum-vulnerable: 0
        assert_eq!(c("SHA-1", "SHA-1"), Some(0));
        assert_eq!(c("SHA-2", "SHA-224"), Some(0));
        assert_eq!(c("RSASSA-PSS", "RSA-PSS-SHA-256"), Some(0));
        assert_eq!(c("ECDSA", "ECDSA-P-384-SHA-384"), Some(0));
        assert_eq!(c("EdDSA", "Ed25519"), Some(0));
        assert_eq!(c("ECDH", "x25519"), Some(0));
        // the post-quantum parameter sets
        assert_eq!(c("ML-KEM", "ML-KEM-768"), Some(3));
        assert_eq!(c("ML-DSA", "ML-DSA-44"), Some(2));
        assert_eq!(c("ML-DSA", "HashML-DSA-87"), Some(5));
        assert_eq!(c("SLH-DSA", "SLH-DSA-SHAKE-128f"), Some(1));
        assert_eq!(c("SLH-DSA", "SLH-DSA-SHA2-256s"), Some(5));
        // none stated: no level, which is not level 0
        assert_eq!(c("AES", "AES-GCM"), None);
        assert_eq!(c("ML-KEM", "ML-KEM"), None);
        assert_eq!(c("HMAC", "HMAC-SHA-256"), None);
        assert_eq!(c("HKDF", "HKDF-SHA-256"), None);
        assert_eq!(c("ChaCha20", "ChaCha20-Poly1305"), None);
        assert_eq!(c("MD5", "MD5"), None);
        assert_eq!(c("X-Wing", "X-Wing"), None);
        assert_eq!(c("SHA-3", "cSHAKE256"), None);
        // (a name under another family's rule is not that family's)
        assert_eq!(c("HMAC", "SHA-256"), None);
    }

    #[test]
    fn a_pre_release_is_its_release() {
        let req = semver::VersionReq::parse(">=0.9, <0.11").unwrap();
        let v = |s: &str| semver::Version::parse(s).unwrap();
        assert!(covers(&req, &v("0.10.0")));
        assert!(covers(&req, &v("0.10.0-rc.18")));
        assert!(!covers(&req, &v("0.11.0-rc.1")));
        assert!(!covers(&req, &v("0.8.9")));
    }

    #[test]
    fn seed_parses_and_validates() {
        let kb = Kb::seed().unwrap();
        assert!(kb.crate_by_name("aes_gcm").is_some());
        assert_eq!(kb.use_of("update", "mac").as_deref(), Some("tag"));
        assert_eq!(kb.use_of("update", "hash").as_deref(), Some("digest"));
        assert_eq!(kb.use_of("new_from_slice", "ae"), None);
        // the same operation either way
        assert_eq!(
            kb.use_of("apply_keystream", "stream-cipher").as_deref(),
            Some("encrypt or decrypt")
        );
        assert_eq!(
            kb.use_of("decrypt_blinded", "pke").as_deref(),
            Some("decrypt")
        );
    }

    #[test]
    fn operations_match_by_crate_and_path() {
        let kb = Kb::seed().unwrap();
        let o = kb.operation("ring", "digest::digest").unwrap();
        assert_eq!(
            (o.primitive.as_str(), o.function.as_str()),
            ("hash", "digest")
        );
        assert!(kb.operation("ring", "digest::Context::new").is_none());
        assert!(kb.operation("sha2", "digest::digest").is_none());
        let seal = kb
            .operation(
                "aws_lc_rs",
                "aead::less_safe_key::LessSafeKey::seal_in_place_append_tag",
            )
            .unwrap();
        assert_eq!(seal.function, "encrypt");
        let bad = SEED.replacen(
            "use = \"digest\"\nalgorithm",
            "use = \"hashing\"\nalgorithm",
            1,
        );
        assert!(Kb::parse(&bad).is_err());
    }

    #[test]
    fn unmodelled_packages_from_metadata() {
        let kb = Kb::seed().unwrap();
        let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let crypto = Some(Unmodelled::Crypto);
        let support = Some(Unmodelled::Support);
        // ml-kem: a cryptography category; der: an encoding too; rustls-platform-verifier:
        // keywords only; age-core: no metadata, listed; block-buffer: listed as support
        assert_eq!(
            kb.unmodelled("ml-kem", &v(&["cryptography", "no-std"]), &v(&[])),
            crypto
        );
        assert_eq!(
            kb.unmodelled("der", &v(&["cryptography", "encoding"]), &v(&[])),
            support
        );
        assert_eq!(
            kb.unmodelled("x", &v(&[]), &v(&["tls", "certificate"])),
            crypto
        );
        assert_eq!(kb.unmodelled("age-core", &v(&[]), &v(&[])), crypto);
        // a name that names an algorithm, the metadata saying nothing
        assert_eq!(
            kb.unmodelled("blake2b_simd", &v(&[]), &v(&["blake2b"])),
            crypto
        );
        assert_eq!(kb.unmodelled("sha1_smol", &v(&[]), &v(&[])), crypto);
        assert_eq!(
            kb.unmodelled("serde_json", &v(&["encoding"]), &v(&[])),
            None
        );
        // ssh-key signs although its categories are der's; totp-rs's metadata names no crypto
        let der_like = v(&["cryptography", "encoding", "parser-implementations"]);
        assert_eq!(kb.unmodelled("ssh-key", &der_like, &v(&["crypto"])), crypto);
        assert_eq!(
            kb.unmodelled("totp-rs", &v(&["authentication"]), &v(&["hmac", "otp"])),
            crypto
        );
        assert_eq!(
            kb.unmodelled("block-buffer", &v(&["cryptography"]), &v(&[])),
            support
        );
        assert_eq!(
            kb.unmodelled("serde", &v(&["encoding"]), &v(&["serde"])),
            None
        );
        // crates.io's slugs whatever their case (rust-crypto's `Crypto`, snowstorm's
        // `Cryptography`); a name after its Rust affix (rust-argon2, no metadata); a name that
        // is an algorithm's, but the categories say what the package is (seed, a web framework)
        assert_eq!(
            kb.unmodelled("rust-crypto", &v(&[]), &v(&["Crypto", "MD5"])),
            crypto
        );
        assert_eq!(
            kb.unmodelled("snowstorm", &v(&["Cryptography"]), &v(&[])),
            crypto
        );
        assert_eq!(
            kb.unmodelled("rust-argon2", &v(&[]), &v(&["argon2", "hash"])),
            crypto
        );
        assert_eq!(
            kb.unmodelled("seed", &v(&["wasm", "web-programming"]), &v(&["frontend"])),
            None
        );
    }

    #[test]
    fn bound_crates_are_looked_up_by_package() {
        let kb = Kb::seed().unwrap();
        // before binding, by name: the package md5 (0.7) has the crate md5
        assert_eq!(
            kb.crate_by_name("md5").map(|c| c.package.as_str()),
            Some("md5")
        );
        // in a build whose crate md5 comes from the package md-5, it is md-5's entry
        kb.bind_crates([("md5".to_string(), "md-5".to_string())].into());
        assert_eq!(
            kb.crate_by_name("md5").map(|c| c.package.as_str()),
            Some("md-5")
        );
        assert!(kb.crate_by_name("ring").is_none());
    }

    #[test]
    fn rejects_values_outside_the_cyclonedx_enums() {
        let bad = SEED.replace("primitive = \"ae\"", "primitive = \"aead\"");
        assert!(Kb::parse(&bad).is_err());
    }

    #[test]
    fn what_protects() {
        let kb = Kb::seed().unwrap();
        for p in [
            "ae",
            "block-cipher",
            "stream-cipher",
            "key-agree",
            "key-wrap",
            "mac",
        ] {
            assert!(kb.protects(p), "{p}");
        }
        for p in ["hash", "xof", "drbg", "unknown"] {
            assert!(!kb.protects(p), "{p}");
        }
        assert!(kb.is_content("hash", "stream-cipher") && !kb.is_content("hash", "mac"));
        assert!(kb.derives("kdf", "HKDF") && !kb.derives("kdf", "Argon2"));
        assert!(kb.protects_by("encrypt or decrypt") && !kb.protects_by("sign or digest"));
    }

    #[test]
    fn rejects_a_family_outside_cyclonedx_and_the_registry() {
        let bad = SEED.replacen("family = \"HKDF\"", "family = \"NOT-A-FAMILY\"", 1);
        let err = Kb::parse(&bad).unwrap_err().to_string();
        assert!(err.contains("NOT-A-FAMILY"), "{err}");
        // a registry family the 1.7 enum lacks is accepted, and not written as algorithmFamily
        let ok = SEED.replacen("family = \"HKDF\"", "family = \"TLS-PRF\"", 1);
        assert!(Kb::parse(&ok).is_ok());
        assert!(!in_family_enum("TLS-PRF") && in_family_enum("HKDF"));
        // an algorithm the registry has no name for is its own family, and no other's
        let kb = Kb::seed().unwrap();
        assert!(
            kb.types
                .iter()
                .any(|t| t.algo.asset == "X-Wing" && t.algo.family == "X-Wing")
        );
        assert!(!registry::valid("X-Wing") && !registry::family("X-Wing"));
        let bad = SEED.replacen("family = \"X-Wing\"", "family = \"X-Wings\"", 1);
        assert!(Kb::parse(&bad).is_err());
    }

    #[test]
    fn a_group_parameter_needs_the_group_it_reads() {
        // a `[[type]]` whose parameter reads its module's group, without the module
        let module = "name = \"KG\"\nmodule = \"^ml_dsa_(44|65|87)::\"\n";
        assert!(SEED.contains(module));
        let bad = SEED.replacen(module, "name = \"KG\"\n", 1);
        let err = Kb::parse(&bad).unwrap_err().to_string();
        assert!(err.contains("no capture group 1"), "{err}");
        // a `[[fn]]` whose `path` has no such group
        let path = "path = \"^ml_dsa_(44|65|87)::try_keygen(_with_rng)?$\"";
        assert!(SEED.contains(path));
        let bad = SEED.replacen(path, "path = \"^ml_dsa_65::try_keygen$\"", 1);
        let err = Kb::parse(&bad).unwrap_err().to_string();
        assert!(err.contains("no capture group 1"), "{err}");
        // a `module` on a `[[fn]]` is its `self_type`'s
        let own = "self_type = \"PrivateKey\"\nmodule = \"^slh_dsa_";
        assert!(SEED.contains(own));
        let bad = SEED.replacen(own, "module = \"^slh_dsa_", 1);
        assert!(Kb::parse(&bad).is_err());
    }

    #[test]
    fn a_signature_read_from_bytes_is_an_encoding_by_any_of_its_readers() {
        let kb = Kb::seed().unwrap();
        let name = |krate: &str, path: &str| kb.aside(krate, path, None, &[]).map(|a| &*a.name);
        // the type's own function, and the standard library's conversion it implements
        // (`<Signature<P> as TryFrom<&[u8]>>::try_from`, by the type's path)
        for (krate, path) in [
            ("ml_dsa", "Signature::decode"),
            ("ml_dsa", "Signature::try_from"),
            ("slh_dsa", "signature_encoding::Signature::try_from"),
            ("ecdsa", "Signature::from_slice"),
            ("ecdsa", "Signature::try_from"),
            ("rsa", "pkcs1v15::signature::Signature::try_from"),
            ("rsa", "pss::signature::Signature::try_from"),
        ] {
            assert_eq!(name(krate, path), Some("encoding"), "{krate} {path}");
        }
        // not a key's: read from its bytes it is its algorithm's setup, cited
        assert_eq!(name("slh_dsa", "signing_key::SigningKey::try_from"), None);
        assert_eq!(name("ecdsa", "verifying::VerifyingKey::try_from"), None);
    }

    #[test]
    fn rejects_a_fn_use_outside_the_cyclonedx_enum() {
        assert!(SEED.contains("use = \"keygen\""));
        let bad = SEED.replacen("use = \"keygen\"", "use = \"keygeneration\"", 1);
        let err = Kb::parse(&bad).unwrap_err().to_string();
        assert!(err.contains("keygeneration"), "{err}");
    }
}
