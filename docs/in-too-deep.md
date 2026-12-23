# How cargo-cbom Works

This document explains how `cargo cbom` works inside: what each stage computes, how it reasons about values, and the implementation choices behind it. What a CBOM is, the tool's design principles, its five layers and how it compares with other tools are in `poc_workflow.md`; this document picks up from there.

---

## 1. What a Run Produces

### 1.1 Running it

A run analyses the code `rustc` compiles for one artifact: a target (the host's, or `--target`), a feature set (the default one, or cargo's `--features`, `--all-features`, `--no-default-features`), the workspace's members (or those `-p` names, with what they depend on) and the `release` profile (or `--profile`). Another target, feature set or member is another artifact, and another run. From the root of a workspace:

```
$ cargo cbom -o cbom.json
$ cargo cbom verify cbom.json --self-test
```

The first command writes the CBOM. The second reopens every source position the CBOM cites and checks that the code there says what the CBOM claims (chapter 8). For reading, `cargo xtask summary cbom.json` (from this repository) prints the CBOM as one line per piece of evidence. Here is one such line, wrapped for this page:

```
occ AES-256-GCM | crypto:algorithm:AES-256-GCM | src/main.rs:24:12 | ring::aead::unbound_key::UnboundKey::new
    [reachable] [call] in app::main; new: setup, not a use;
    algorithm from ring::aead::algorithm::AES_256_GCM in the arguments;
    key: rng (rand::SecureRandom::fill); line: `..`; code: `UnboundKey::new`
```

Read it left to right. There is an **asset**, AES-256-GCM. One **occurrence** of it sits at `src/main.rs`, line 24, column 12, where the code names `UnboundKey::new`. The details say the call is *reachable* from `main` and that it sets a key up rather than encrypting anything. They say the algorithm comes from the descriptor `AES_256_GCM` written in the call's own arguments, and that the key was filled from a random number generator.

### 1.2 What the output contains

Every finding is a CycloneDX component of type `cryptographic-asset`. There are three kinds:
- **Algorithms** (`crypto:algorithm:<name>`), named after the CycloneDX Cryptography Registry: `AES-256-GCM`, `HMAC-SHA-256`, `ECDSA-P-256-SHA-256`, `x25519`. Each has a family, a primitive (AE, hash, MAC, signature…), a mode, a curve or parameter set where it has one, and the functions the program uses it for (`encrypt`, `digest`, `sign`, `keygen`…). An algorithm computed *inside* another one is a **component** of it: the SHA-256 inside `Hmac<Sha256>`, or the BLAKE2b inside Argon2. It gets its own asset and an occurrence at the outer call ("part of PBKDF2-SHA-256-1000-32").
- **Key material** (`crypto:material:<kind>:<algorithm>`): the keys, nonces, salts and passwords handed to a crypto API, with where each one comes from (its *provenance*, section 6.7).
- **Unknowns** (`crypto:algorithm:unknown:<primitive>:<package>`): an operation the code performs whose algorithm the tool could not determine, with the reason (section 6.4), or a call into a crypto package that the boundary check cites itself because nothing else accounts for it (section 6.10).

An algorithm also says how it stands against a quantum computer, where NIST says it: `nistQuantumSecurityLevel` is the security category that NIST IR 8547 (Transition to Post-Quantum Cryptography Standards, October 2026) gives the algorithm, 1 to 5, or 0 where none of the categories is met, and `rcbom:quantum-level:source` cites the table. The levels are data of the knowledge base (`[[quantum]]`, by family and name), and only what the report's tables state: 0 for the public-key algorithms it lists as quantum-vulnerable (RSA, ECDSA, EdDSA, elliptic-curve Diffie-Hellman, X25519 with it); the parameter sets of ML-KEM (1, 3, 5), ML-DSA (2, 3, 5) and SLH-DSA (1, 3, 5); AES by its key (1, 3, 5), whatever the mode; SHA-2, SHA-3 and SHAKE by their collision category, the lower of the two the report gives (SHA-256 is 2, SHA-384 4, SHA-512 5, and SHA-1, SHA-224 and SHA3-224, below category 1, are 0). An algorithm the tables do not name has no level, and that is not level 0: HMAC, HKDF, PBKDF2, Argon2, ChaCha20-Poly1305, BLAKE2, BLAKE3 and MD5 have none, nor an AES whose key length the analysis did not find, nor a hybrid (X-Wing's parts have theirs). The run prints the level-0 algorithms on one line, where a migration starts, and the verifier checks each level against the knowledge base.

Each occurrence is a source position plus an `additionalContext`, the text after the position in the line above, which says what was found there and why. Positions are relative to the workspace. They read `<package>-<version>/<path>` inside a dependency, and `target/<path>` in code a build script generated.

Properties named `rcbom:*` carry what CycloneDX has no field for. These include reachability, the provenance of each key role (`rcbom:provenance:key=hard-coded`), findings (`rcbom:finding=hard-coded-key`), parameters the registry name does not spell out (`rcbom:param:nonce_bytes=12`), the run's toolchain, target, features and profile, and the run's checks: the boundary check's counts (`rcbom:run:boundary-check`, section 6.10) and, with `--check-walk`, the walk check's (`rcbom:run:walk-check`, section 5.6).

One package can build several binaries. rage, for instance, builds `rage` and `rage-keygen`. The document lists the artifacts it covers (`rcbom:run:artifact`), and when there are several, every occurrence and asset is tagged with the artifacts that use it (`[artifacts: bin rage-keygen]`, `rcbom:artifact`). That way the reader can see that `rage-keygen` only uses X25519, although the package as a whole uses about twenty algorithms. Section 5.5 explains where the tag comes from. A binary the manifest declares may also be missing from the build: cargo leaves out, without a word, a `[[bin]]` whose `required-features` are not enabled, and a package all of whose binaries need a feature builds nothing and reports success (qsv 16.1.0 with its default features: no crate compiled, and a CBOM of the manifest's crypto packages and no code). The document describes the build, so it says what the build lacks: each binary of a selected member that no walk is of is named in a note of the run (`rcbom:run:note`, also printed), with the features its manifest builds it only with, and a build that holds no binary and no library of the workspace is said to hold none (`regress/select-05`, `select-06`).

---

## 2. How the Stages Fit Together

### 2.1 The pipeline

```
cargo cbom
 |
 |- Layer 1: rcbom-manifest      cargo metadata + Cargo.toml + Cargo.lock   (nothing compiled)
 |     crypto packages, backends, native libraries, where each enters the build
 |
 |- Layer 2a: rcbom-driver       cargo +nightly check, with RUSTC_WRAPPER=rcbom-driver
 |     every crate compiles normally; the driver reads its MIR and writes "facts" (JSON):
 |     sites, where values come from, how they move between functions, what is reachable
 |
 |- Layer 2b: rcbom-analysis     stable Rust; reads the facts and the knowledge base
 |     matches sites, follows values, labels sets, finds provenance, builds assets
 |
 |- Layer 4: rcbom-vuln         with --advisories: the RustSec advisories of the build's packages,
 |     asked of the walk of 2a, each with a verdict
 |
 |- assembly                     CycloneDX 1.7 JSON, validated against the schema on every run
 |
cargo cbom verify               an independent check of every position the CBOM cites
```

**Layer 1** reads only manifests and the lockfile, so it is fast and runs no code. **Layer 2** compiles the project and looks at the code itself. Layer 2 is split into a *driver*, which needs the compiler, and an *analysis*, which does not.

### 2.2 Three decisions that shape everything

> **Why analyse MIR?** Rust code can be looked at in roughly three forms:
>
> - **Source text** is what you wrote, but macros, method resolution, type inference, trait dispatch and generics are all unresolved. To know that `h.update(x)` is `<Sha256 as Digest>::update`, you need the compiler.
> - **LLVM IR** is fully resolved, but types are lowered to bytes, generic names are mangled, and source positions are only approximate.
> - **MIR** (*Mid-level IR*) is in between. It is the compiler's own representation of each function body after type checking: every call names exactly which function it calls (with its generic arguments), every value has a type, and every statement keeps its source span.
>
> MIR is also where the borrow checker works, so it is designed to make data flow explicit. We ask the compiler for the least optimised MIR (`-Zmir-opt-level=0`), because optimisation merges and drops the definitions and spans we follow.

> **Why a compiler wrapper around `cargo check`?** Cargo lets you replace `rustc` with a wrapper (`RUSTC_WRAPPER`). Our wrapper, the driver, compiles every crate exactly as `rustc` would and additionally reads its MIR. That gives us the real build: the features Cargo resolved, the `#[cfg]`s that apply, the dependency versions in the lockfile, and the code build scripts generate. We use `cargo check` because we need type-checked MIR, not machine code. Cargo's own caching also works for us: a crate it does not rebuild keeps the facts we wrote for it.
> One consequence: building a project runs its build scripts and procedural macros, so only run Layer 2 on code you trust, or in a container.

> **Why split a nightly driver from a stable analysis?** Reading MIR needs the compiler's internal API (`rustc_private`), which exists only on nightly and changes between nightlies. So everything that touches the compiler lives in one binary, `rcbom-driver`, pinned to one nightly (`nightly-2026-09-25`). It uses `rustc_public`, the compiler's emerging stable MIR API, and drops to `rustc_middle` only where `rustc_public` does not expose something yet. The driver's output is plain, structured JSON (the *facts*, `crates/rcbom-facts`). The facts know nothing about cryptography; they describe code. Everything else (the knowledge base, matching, the CBOM, the verifier) builds on stable Rust and can be tested without a compiler.

### 2.3 How a run proceeds

`crates/cargo-cbom/src/main.rs` drives a run:

1. Load the knowledge base (`crates/rcbom-kb/data/seed.toml`) and run Layer 1.
2. Unless `--manifest-only` was given, run `cargo +nightly-2026-09-25 check --workspace --profile release` with `RUSTC_WRAPPER` pointing at the driver. Environment variables tell the driver which crates the knowledge base covers.
3. Load the facts of every unit Cargo reports (fresh or rebuilt) and run the analysis. It ends with the boundary check (section 6.10): every call the walks record into a crypto package is cited, excused, or cited by the check itself.
4. With `--check-walk`, build each binary once more, unoptimised, to check the walk against the linker (section 5.6).
5. Assemble the CBOM, validate it against the vendored CycloneDX schemas, and write it.

The facts live under the target directory (`rcbom/facts/<crate>.json`). A stamp file records every input of the driver other than the sources: the driver binary, the compiler, the crate lists, features, profile and options. If any of them changes, the cache is discarded. The facts also carry a format version (`FACTS_VERSION`), checked when they are loaded.

The driver adds three compiler flags. `-Zalways-encode-mir` puts every dependency's MIR in its metadata, so the walk can follow calls into dependencies. `-Zmir-opt-level=0` keeps MIR close to the source. `-Zspan-free-formats` names closures by path rather than by file position.

---

## 3. Layer 1: Reading the Manifest

Layer 1 (`crates/rcbom-manifest`) uses `cargo metadata` (the resolved dependency graph and features, nothing compiled) and reads the manifests and the lockfile as text. It finds:

- the crypto packages that ship, each matched against the knowledge base by package name and version range, with its role (`algorithm`, `trait` or `protocol`, chapter 4); a package the knowledge base has at a version it does not cover is marked so (`rcbom:kb-coverage=unsupported-version`), and its calls are reported as unknowns;
- crypto packages the knowledge base does not model, recognised from their metadata (a `cryptography` category, or a keyword such as crypto, encryption, tls, in any case, as crates.io's slugs are: rust-crypto's `Crypto`, snowstorm's `Cryptography`), an explicit list, or, when the package declares no category at all, a name that names an algorithm of the Cryptography Registry (its first part or all of it, after an affix that says the crate is Rust's: `blake2b_simd`, `sha1_smol`, `rust-argon2`; procedural macros never count; a web framework named `seed` declares what it is). These are reported as *unmodelled* crypto packages, so a long-tail library is at least named. Among them, encodings and parsers of crypto data (categories encoding, parser-implementations, memory-management: der, pkcs8) are `support`, and so are the helpers on a `support` list whose metadata says cryptography but which compute none (block-buffer, subtle, the constant-time crates cmov and ctutils). Metadata cannot tell every case: ssh-key, which signs, has der's categories, and totp-rs names no crypto at all, so an explicit `crypto` list holds those (with ssh-agent-lib, quinn-proto, age-core, hyper-rustls, and native-tls with its wrappers, which name no crypto either). A package that neither its metadata, the lists nor its name show to be crypto is a known limit (README, Limitations): the driver records calls only into the packages Layer 1 lists, so it is missed by both layers; one filed as support still has its operations in Layer 2, unknown or named, cited inside it;
- the backend that features select (for example rustls with ring or with aws-lc-rs), and the native libraries the build links;
- where each package enters the build: the `Cargo.toml` line of a direct dependency, or the `Cargo.lock` entry of a transitive one, with the chain that pulls it in (`reached via t1 -> aes-gcm`).

Each package in the knowledge base also lists *candidates*: the algorithms it can provide (`AES-GCM` for `aes-gcm`). Candidates become assets only when Layer 2 confirms nothing from that package. So a crate that is compiled in, but whose algorithms the code never visibly uses, is still listed, coarsely.

---

## 4. The Knowledge Base

The knowledge base (`crates/rcbom-kb/data/seed.toml`) tells the analysis which items of which crates are cryptography and how to name them. It is validated when it is loaded: its patterns must compile, its families must exist in the CycloneDX registry, and a boundary model must name an enum the knowledge base defines.

Matching is **structural**. Entries name items by their *defining path* (where the item is declared, crate first), not by how a program imports it. They also say which generic argument carries what, and which versions an entry covers. `use aes_gcm::Aes256Gcm` and a re-export of the same type through another crate are the same item to the matcher.

The main sections:

| section | what it says |
|---|---|
| `[[crate]]` | a crypto package: versions, role, Layer 1 candidates |
| `[[type]]` | a type that *is* an algorithm (`aes_gcm::AesGcm<Aes256, U12>`): a name template filled from its generic arguments (`AES-{key}-GCM`), family, primitive, parameters |
| `[[static]]` | descriptors: statics and constants that stand for an algorithm (`ring::aead::AES_256_GCM`, aws-lc-rs's constants) |
| `[[fn]]` | functions that are an algorithm by themselves (`pbkdf2::pbkdf2_hmac::<Sha256>`), and constructors whose arguments name parameters (`Params::new(m, t, p, len)`) |
| `[[operation]]` | calls that *perform* an operation, and which argument carries the algorithm (`ring::digest::digest` takes it as argument 0) |
| `[[advisory]]` | the functions at fault in advisories that name none, by version (chapter 9) |
| `[[use]]` | which method names are which function (`seal_in_place_append_tag` encrypts) |
| `[[role]]`, `[[source]]` | which argument is a key, nonce, salt or password; where key material may come from (environment, files, an RNG, a derivation) |
| `[[part]]` | algorithms a family computes inside itself (Argon2's BLAKE2b) |
| `[[boundary]]`, `[[enum]]` | *boundary models*: an API whose algorithm is a value the program chooses (jsonwebtoken's `Header.alg`) |
| `[[protocol]]` | protocol configuration (rustls versions, suites, groups) |
| `[unmodelled]` | packages without entries: Layer 1's crypto and support lists, types that compute no cryptography (`SmallRng`), method names that say nothing without a modelled type, stream steps and traits (`update`, `io::Write`), and relays (tokio-rustls) |
| `[semantics]` | what some packages' APIs mean: those drawing from the generator they are given (rand), modes over a block cipher (ctr), types whose `Default` is a constant (generic-array), algorithm getters, output steps, calls that fill a whole buffer (`fill_bytes`), how generators' type names end, and wrapper packages (uuid: not cryptographic, but its calls into the crypto set are its caller's, 6.10) |
| `[[aside]]` | calls that are no operation, by trait or by a crate's path, each with its reason (a view, a copy, a wipe, an accessor, a comparison): what the boundary check excuses (6.10) |

### 4.1 Roles and stop crates

A package's **role** decides how the code walk treats it:

- **`algorithm`** crates (ring, aes-gcm, sha2…) implement primitives. A call *into* one is evidence. The code inside it is not: it is how SHA-256 is computed, not a use of it.
- **`trait`** crates (`digest`, `aead`, `cipher`…) define the RustCrypto traits. They are treated like algorithm crates.
- **`protocol`** crates (rustls, jsonwebtoken) configure primitives. Their own code *is* evidence: rustls choosing a cipher suite is a use.

Algorithm and trait crates are **stop crates**: the walk (section 5.5) does not record sites inside them. It enters them only to learn which crates run, and to follow calls back into your code, such as a closure you pass in.

> **Why stop?** Without stop crates, every SHA-256 call in your program would also produce dozens of occurrences inside `sha2`'s compression function. Those are not decisions your program makes, and they would bury the ones it does. The call into the library is the fact that matters.

### 4.2 Parameters

An entry's name template has placeholders (`PBKDF2-{hash}-{iterations}-{length}`). The entry says where each one comes from:
- a type argument, mapped to a name or read as a `typenum` length;
- an integer constant argument, or an enum constant by its discriminant; read through the standard library's functions that hand back the integer they are given (`[semantics] value_passes`: `NonZeroU32::new(100_000).unwrap()`), and from a constant of a struct that is one integer (`const ROUNDS: NonZeroU32`);
- an array argument's length;
- a fixed default of a constructor;
- a capture group of the regex that places the entry's item, a type's `module` or a function's `path` (`group`): the parameter set a crate names by module (`fips204::ml_dsa_65::KG`, `pqcrypto_mlkem::mlkem768::keypair()`, fips205's `slh_dsa_sha2_128s::PrivateKey`);
- the call the value is later passed to.

Parameters that are not part of the name are reported as properties (`rcbom:param:tag_bytes`). A placeholder that cannot be resolved stays open, with `rcbom:param:unresolved` and the reason, rather than being filled with a guess.

A name is one the Cryptography Registry produces, and its family one of the registry's. An algorithm the registry has no name for is its own family, and no other's: X-Wing, the hybrid of ML-KEM-768 and X25519, is reported under that name with `rcbom:registry-name=unmatched`, and what it computes inside itself (ML-KEM-768, X25519, the SHA3-256 that combines their secrets) as its components, `[[part]]` entries, wherever it is used. A variant a method selects is an entry of its own: the pre-hash signatures of fips204 and fips205 (`try_hash_sign`, `hash_verify`) are HashML-DSA and HashSLH-DSA, as ed25519-dalek's `sign_prehashed` is Ed25519ph.

### 4.3 Versions and generations

A `[[crate]]` entry covers a range of versions; an item of the package at another version is an operation of unknown algorithm, with the reason (6.4). A pre-release is taken as the release it leads to: `0.10.0-rc.18` is inside `>=0.9, <0.11`, and `0.11.0-rc.1` is not. Semver's own matching leaves every pre-release out of a range that names none, and crates are built against release candidates for months (russh builds ssh-key's candidates of rsa, argon2 and blake2). RustCrypto has two generations in use: the one of digest 0.10 (crypto-common 0.1, generic-array), where `sha2::Sha256` is an alias of a wrapper around a core type, and the one after it (digest 0.11, crypto-common 0.2, hybrid-array), where each hash is a struct of its own, `Hmac<D>` is a struct over the hash, `Mac::new_from_slice` moved to `KeyInit`, cipher's block traits were renamed, and chacha20 names its rounds by a marker type. Both are covered, each crate of a build being matched by its own version (dufs builds sha2 0.10 and 0.11 together).

Most entries hold for both generations, because they name what did not change. One that holds for one generation only says so with `versions` (`[[type]]`, `[[static]]`, `[[fn]]`, `[[operation]]`): pbkdf2 0.12's `Pbkdf2` is a unit struct whose `hash_password` uses the crate's defaults, 0.13's a value holding its algorithm and costs, so the entry that names the defaults is 0.12's only. Without this, an entry written for one generation would silently name the other's item of the same name. The version is read from the crate the item belongs to (by its `StableCrateId`); for a call known only by its crate's name (a constructor in an origin tree), the entry holds when it does for every crate of the build so named.

---

## 5. Inside the Driver: From MIR to Facts

This chapter follows the driver (`crates/rcbom-driver`) as it compiles one crate. It answers four questions about the code:
- *where* the program touches a crypto library (sites);
- *where each argument's value comes from* inside a function (origins);
- *how values move between functions* (links);
- *what code can run at all* (the walk).

### 5.1 A short primer on MIR

Take this function:

```rust
struct Config { hash: &'static ring::digest::Algorithm }

fn fingerprint(cfg: &Config, data: &[u8]) -> ring::digest::Digest {
    ring::digest::digest(cfg.hash, data)
}
```

Its MIR looks roughly like this (simplified):

```
fn fingerprint(_1: &Config, _2: &[u8]) -> Digest {
    let mut _0: Digest;                       // the return place
    let mut _3: &ring::digest::Algorithm;
    bb0: {
        _3 = copy ((*_1).0: &ring::digest::Algorithm);   // cfg.hash
        _0 = ring::digest::digest(move _3, copy _2) -> bb1;
    }
    bb1: { return; }
}
```

Three things to notice:
- **Locals.** Every value lives in a numbered local (`_1` is `cfg`, `_3` a temporary). A *place* is a local plus a path into it: `(*_1).0` is "field 0 of what `_1` points to".
- **Calls are resolved.** The call names `ring::digest::digest` exactly; a trait method call would name the trait method and its `Self` type.
- **Basic blocks** (`bb0`, `bb1`) are straight-line code ending in a jump, a call or a return. An `if` becomes two edges, and a loop becomes an edge back.

Generic functions have one MIR body, but at run time they exist as **instances**, one per set of type arguments (`seal::<Aes256Gcm>`). Producing those copies is called *monomorphization*. It matters because `seal::<Aes256Gcm>` and `seal::<ChaCha20Poly1305>` use different algorithms.

### 5.2 Sites: where the program names a crypto item

The driver scans every function body, and every static and const initializer, of every crate. It does not follow calls during this scan. A **site** is a place where code names an item of a crate the knowledge base covers. There are three kinds:

- **Call sites** (`UnboundKey::new`, `<Sha256 as Digest>::digest`, `Aead::encrypt`) record the callee's defining path, the `Self` type and generic arguments as type trees (`AesGcm<Aes256, U12>`), and where every argument's value comes from (its *origin*, next section). A standard-library trait's method on a crypto type is a site when the trait makes, feeds or reads the value: `Default`, `From`, `TryFrom`, `FromStr`, `Into`, `TryInto`, `io::Write`, and `core::hash::Hasher` (siphasher's types are fed by `write` and read by `finish`). `Clone`, `Debug`, `Drop` and the like on a crypto value are no sites; the boundary check (6.10) accounts for them. A call inside an algorithm or trait crate to a function of its own is recorded without its arguments' origins: the analysis takes nothing such a crate's code calls as evidence, and those origins are the bulk of what such a crate would write (p384's generated field arithmetic has two thousand carry-chain calls whose arguments are each a tree of hundreds of earlier calls: 190 MB of facts for one crate, before).
- **Pointer sites** are calls through a function pointer or a `dyn Fn`. The driver records where the pointer comes from, so the analysis can find which functions it may be (section 6.6).
- **Static and const sites** are a descriptor named in code (`&ring::digest::SHA256`). These are read from the MIR *before* constant evaluation, because evaluation loses names: aws-lc-rs's algorithms are `pub const`s copied by value, and once evaluated they are just bytes.

Each site belongs to an *owner* (a function or a static) and gets a **tier**. It starts a `present` (compiled) and becomes `reachable` if the walk (section 5.5) reaches its owner.

### 5.3 Origins: where an argument comes from

For each argument of a call site, the driver builds an **origin tree** from the function's data flow. It runs a reaching-definitions analysis: for each use of a place, which assignments could have produced the value it holds there? An assignment *kills* earlier ones to the same place. Writes through references, and calls that take `&mut`, define what the reference points to.

The leaves and nodes of the tree say what kind of value it is:

| origin | meaning |
|---|---|
| `Data` | a static or const (`&SHA256`) |
| `Const` | literal data: its length, whether it is all zeros (`[0u8; 12]`) |
| `Unit` | a value of a field-less type or a function item (`OsRng`, `Algorithm::HS256`) |
| `Param` | a parameter of the function |
| `Call` | the result of a call, with its arguments' origins, and the body it actually runs when that differs from the callee's item (a trait method on a known type, a generic instance) |
| `Field`, `Set`, `Written` | a field read from a value; a write into a field; what a callee writes through a `&mut` argument |
| `Any` / `All` | one of several definitions (an `if`) / a value made of several parts |
| `Loop`, `Truncated`, `Unknown` | depends on its earlier value / a bound was hit / not known |

For `fingerprint` above, the origin of `digest`'s first argument is `Field(Param(cfg), hash)`: field `hash` of what the parameter `cfg` points to. The driver stops at the function's boundary. What `cfg.hash` holds is the subject of the next section.

The tree is bounded in depth and width, and in nodes: once a tree has read 400 operands, no further place is read either. Hitting a bound is recorded (`Truncated`), never silently cut. The node bound once covered only operands, so reading the value before each write through a raw pointer could recompute the same definitions without end. Rayon's `partition_in_blocks` took 45 minutes on its own and now takes a quarter of a second. A place read through a move, a borrow or a field is no operand and costs no depth, and the places under way are held only along the way to each (a loop is cut where it closes): in qoi 0.4.1's encoder, where a pixel, its hash index and a run length are each made of the others' values of the turn before on every branch, the ways to one place multiplied at each step and the search did not end at all (found by an unseen package, imagepipe). A tree now reads at most 20,000 places as well; no search of the fixtures or the labelled projects reads as many (`regress/driver-49`). The trees of one body are bounded together too. In a compression function written out round by round, each call's arguments are the calls before it, and every tree grew to its 400 nodes: bitcoin_hashes 0.14's SHA-512 `process_block` has 448 calls and held 67 MB of facts, the crate 727 MB, and the analysis of a program of seven lines that hashes with it (`regress/analysis-198`) took 3.5 GB to read them back. Once a body's trees hold 32,768 nodes together, a further tree is read up to 17: a constant, a named item, a parameter, a call's result with its arguments and a selector over sixteen values are still found, the rest is `Truncated`. The largest body of the fixtures that is no such function holds a fourth of that (rustls's `handle_client_hello`); the crate's facts are 91 MB now and the program's analysis takes 0.7 GB. `cargo xtask e2e` fails a fixture whose facts for one crate are over 128 MB, so that a part of the facts that grows with something else than the code is seen when it appears. What the driver holds while it reads a crate was the next cost, found on a package of the eleventh batch: rhwp 0.9.1 is one crate of 957,000 lines, the compiler alone takes 5.5 GB to check it, and the driver had grown past 11 GB when the sweep's limit stopped it, after a quarter of an hour. Three things were its own. A closure's captures are looked up in the function it is written in, one capture at a time, and each look-up converted that function's body from the compiler's and computed its definitions anew; so did every closure followed to what it returns. A body that the queries of another read is kept now, with its definitions, while it is among the last four asked for. Whether a type holds a cell was asked by walking its fields along every path of ten steps, for every local of every body, and a document's types lead back to themselves through their `Vec`s: the answer for a type at a depth is asked once. The scan of the crate went from 705 seconds to 139, its closures inside functions of thousands of lines from twenty seconds each to under four. And the calls between a program's own functions that carry no algorithm, which are kept with the origins of every argument to tell whether a value depends on the program's input, were 49,133 records there: 937 MB as written, 4 GB as held (an origin is 192 bytes in memory, and a list grown by one element has room for four). The analysis reads those of the functions it asks about, a few of them. The driver writes each to a file beside the crate's facts when its body is summarised (`<unit>.argcalls`), the facts say where each one is (`Links::arg_call_refs`), and the analysis reads a function's callers there the first time it asks for them: the same records, none cut, held by neither. The command itself held the facts it had read, 6.8 GB, while the walk check built the program's binaries beside it; that build is made before the facts are read now. rhwp's run takes 17 minutes and 8.9 GB at its highest, the driver on the one crate: 949 positions verified, every shifted one rejected, no gap on three binaries of up to 305,511 linked functions.

**A large body** costs what its definitions cost. A function is read through its definitions: each assignment, each call's result, each write a call may make through a `&mut` it is handed, and which of them reach each block. cranelift-codegen's generated `constructor_simplify` (a dependency of nab 0.13.3, a package of the eleventh batch) is one function of 30,712 blocks, generic over a context whose associated types the driver cannot look into: a value of such a type may hold a `&mut`, so a call it is handed to may write any place the body lends, and the function has 2,000 such calls and 3,117 places lent. Each such write defined each such place, 6.3 million definitions, and the definitions reaching each block were a bit for each of them in each block: the driver held 13.5 GB a minute into the crate, and the sweep's limit stopped it. Nothing of this is cut; it is held differently. A place has one such definition, made at every write that defines it, and the places the same writes define share the list of them; where a read asks which of the writes reach it, they are found from the read back. What a definition ends is held once for all the definitions of its place that end alike: a `&mut` parameter handed to each of 12,000 calls is ended by each of them, which was a list of 12,000 for each. The sets are computed in sweeps over the blocks in reverse postorder until a sweep changes nothing, as many sweeps as loops are nested and two; taken one block at a time, each of 3,125 loops one after the other sent what goes round it down all the blocks after it, 44 million visits of 28,135 blocks. Whether an argument's value at entry is overwritten before a read, which is asked of every write through a `&mut` parameter at every read after it, is read off the blocks' dominators, where the body was searched each time. The definitions of a local that has 64 or more are found by block, the definitions that may overwrite another's value are listed once for a read and not once for each definition, and how often the body lends each local is counted once. The crate takes 21 seconds and 1.5 GB now, that function 3.4 seconds. `regress/driver-56` is such a function written small: 3,125 loops one after the other, 12,500 such writes and 3,129 places lent, 39 million pairs, read in 16 seconds within 1 GB, with the four answers that depend on such writes as they were (a value any of the calls may have changed, one set after them all, a field set after the last of them, a field set before one of them). `RCBOM_DEBUG_FLOW` prints these counts for each body of 64 blocks or more, and `RCBOM_CHECK_FLOW` has every answer read off the dominators searched for as well and the two compared, which the fixtures and the labelled projects are run with when this code changes.

**Many records** cost what holding them and adding them cost. What a body stores into fields, returns, writes and calls is added to its crate's records without duplicates, and the analysis gathers the records of all the crates by field and by function, again without duplicates. Each addition searched the list it was made to. The time zones of chrono-tz 0.8.6 are 596 constants that store 131,506 fields, all of them into two fields of one struct: the driver took 727 seconds to add each constant's records to the crate's, and the analysis 192 to gather them, so that smol_db_common 1.4.0, a package of the twelfth batch with 88 packages in its lock file, took twelve minutes. A list longer than sixteen records has an index of where they are, by their hash (`rcbom_facts::Seen`): a record found there is compared whole, the list and its order are what the search made them, and the facts and the CBOM are the same byte for byte. The crate is scanned in 2.2 seconds and its records gathered in 0.2, and the package takes 21 seconds. The records are also most of a large build's facts. Of the 1,961 MB of mockforge-ui 0.3.249 (816 crates, a package of the eleventh batch), what functions return is 657 MB, what they write through their parameters 478, the calls between them 130 and the stores into fields 51, and the analysis held them twice, as read and in the index it makes of them: 10.7 GB at its peak. They are moved into the index, and it holds 7.2 GB, with the same CBOM. And what the driver's bound leaves unrecorded is a list too: the instances whose summaries it did not make, by name, 18,660 of them in provekit-whir 0.2.0 (a package of the thirteenth batch; arkworks' field arithmetic, generic over the field). Two questions the value search asks at every step, whether a function is an instance of such an item and whether a trait method has such an implementation, parsed every one of those names each time, and the analysis took twenty minutes. Both are sets made once with the index (`cut_bases`, `cut_methods`), and the package takes three and a half minutes in all, its CBOM the same. And what a key or a nonce comes from is a search too, up the callers. A parameter is what each caller of its function passes, a caller's parameter what its own callers pass, and a field of a value is each value written there, as often as not a field of another value. The search followed every way up, twelve levels at most, and kept no answer: the same parameter and the same field were asked about again along each way that reaches them, as many times as there are ways. justssh 0.4.0 (fifteenth batch) holds its cipher state in a field of its transport that every key exchange writes, and its analysis had not ended when the run was stopped after ninety minutes, the build having taken twenty seconds; a program of eleven levels of six functions, each calling every one of the next with the key it was given, has 6^11 ways from the key to its use (`regress/analysis-201`: the build before does not end in seven minutes, this one takes five seconds). Three answers are kept now: the classes of a function's argument with the fields read of it, the classes of a field read of a value in a function, and the values in a field of a value. The depth a question is asked at changes its answer only where the search below it meets the bound of twelve, so an answer the bound did not cut is kept with how far below the question the search went and serves at any depth that leaves as much room, and one the bound cut is kept for its depth alone: the classes are what the search without the answers gives, and every fixture's CBOM is the same byte for byte. justssh takes four minutes, nearly all of it in finding what is in those fields, each a different question.

**Pointers are where precision is hard.** Consider:

```rust
let mut a = &SHA256;
let r = &mut a;
*r = &SHA512;
digest(a, data);
```

The write through `r` changes `a`. To see that, the driver follows `r` back to what it points to. The rule is simple to state:

> A write through a pointer is **exact** only when the driver proves the one place the pointer points to. In every other case it lands as a *possible unknown* on every place the write may reach: every place the function has lent out by `&mut`, and what each `&mut` parameter points to, whenever its type can hold the value written. Examples of other cases: a pointer taken from somewhere the driver does not follow, a search past its bound, a type that may hide a `&mut` (a closure's captures, a type parameter).

This rule is one of the main decisions in the tool. The driver handles many concrete shapes exactly:
- a `&mut` kept in a struct or tuple the function builds;
- a `&mut` kept in a `Vec`, `Option` or `Box` that the function only fills and empties through standard calls;
- a holder handed to one of the program's own functions;
- a borrow a function returns.

But the list of shapes is never complete. The rule guarantees that a shape the driver does not know about produces an honest unknown instead of a silently missing value.

**Interior mutability** gets the same treatment. A shared borrow of something holding a `Cell`, `RefCell`, `Mutex` or similar, handed to a function outside the standard library, may be written through, just like a `&mut`.

**Closures** are followed where the driver can see who runs them. A closure moved into `iter().map(..)`, `Option::map` or `and_then` runs on the receiver's values, so the driver records it as a call with those values. A closure handed somewhere the driver does not follow gets unknown inputs beside its known ones. A closure and the body that builds it read each other: what the closure may assign through a `&mut` capture and what it returns are read for the body's flow (its reaching definitions), and what the closure captured, a value or a function it then calls, is read in the body, from that same flow. Read for the flow of its own parent, a closure would ask for the flow being computed, and that one for the closure again. flexi_logger 0.31.8's `write_buffered` hands on a closure that assigns `result` through one capture and calls `format_function`, held in another: looking for where the parent names that function, the driver started the parent's flow anew at each turn and filled the compiler's stack (qsv 16.1.0, eighteenth batch). While a body's flow is being computed nothing of that body is read for it (`building`): the capture is then a value the closure was given, as its parameters are, and the flow is computed once (`regress/driver-60`).

> **Why not just track every pointer precisely?** That is the job of a points-to analysis (chapter 7). It is expensive and, done flow-insensitively, imprecise in its own ways. The origins analysis is local and fast. It follows the shapes real code uses and, crucially, it knows when it does not know.

### 5.4 Links: values across functions

Origins end at a function's boundary. To continue across functions, each crate also records **links** for the values that can carry an algorithm or a key: types that involve a crypto crate's type, such as `&'static ring::aead::Algorithm`, `ring::hmac::Key` or `&dyn VerificationAlgorithm`.

- `fields`: what each function stores in each struct field (`Config { hash: &SHA256 }`, `x.hash = v`, writes through `&mut`).
- `returns`: what each function returns, whole and per field.
- `calls`: the program's calls of its own functions, with every argument's origin. This resolves a parameter: it holds whatever its callers pass, the algorithm and the key material beside it (`stretch(prf, password.as_bytes(), ..)`).
- `writes`: what a function leaves behind a `&mut` parameter when it returns. A function that re-points or lends the parameter gets "the value before, and an unknown".
- `statics`: what a static whose contents change at run time may hold (`static mut`, `OnceLock`, locks), and statics that are aliases or tables of others.
- `coercions` and `dyn_calls`: which types the code turns into which trait objects, and the calls made on trait objects (section 6.6).
- `named` and `opaque`: the program's functions made into function pointers or trait objects, and those handed to code the tool does not follow.
- *instance summaries*: the same records for the instances of generic functions that other records name, so that a trait method inside a generic function resolves for each type.

Back to the example. Suppose `main` does `let cfg = Config { hash: &SHA256 }; fingerprint(&cfg, b"hi")`. The links say that `main` stores `&SHA256` in `Config.hash` and that `main` calls `fingerprint`. The analysis can then answer `Field(Param(cfg), hash)` with SHA-256.

Links are **flow- and context-insensitive**. A field holds any value stored into it anywhere in the build, and a parameter holds any argument passed for it by any caller. That is an over-approximation: it may include values that never reach a given call. The analysis therefore labels every member of a set with *how* it reaches the call (section 6.5), so that "possibly" is never presented as "certainly".

### 5.5 The walk: what can run

Compiling a crate makes all of its code *present*. Most of it never runs in a given binary. The driver therefore **walks** the graph of instances from the program's entry points and marks what it reaches:

- **Roots.** For a binary: `main`, what the standard library runs with its result (`<T as Termination>::report`, which prints an `Err` with its `Debug`), and whatever the linker keeps regardless of callers (`#[no_mangle]`, `#[used]`), in its own crate. From its dependencies: their `#[used]` statics; the functions they define for the standard library to call by symbol, which are the allocator functions of a `#[global_allocator]` (oha declares its allocator in its library; the shipped standard library has no MIR for most of the code that allocates, so no call leads there); and, where the build links code that is not Rust's (a library some crate's build script compiles and links statically), every function they define under a symbol name of their own (`#[no_mangle]`, `#[export_name]`), since that code calls those by name and no Rust code may: the callbacks secp256k1-sys defines for the C library it builds (`rustsecp256k1_v0_10_0_default_illegal_callback_fn`), the randomness PQClean's C draws through pqcrypto's `PQCRYPTO_RUST_randombytes` (`regress/driver-51`). Without such code only a declaration reaches a function by its symbol, and one nothing declares is not run (`regress/driver-37`). For a library in the workspace: its public, non-generic API, its public statics, and what its exported generic or inline functions call.
- **A library's generic functions.** Only their users instantiate them, so the walk sees no instance. What they run whatever their type arguments is still reached: a call in them whose callee and arguments are all known is a root (ssh-key's `PrivateKey::decrypt(&self, password: impl AsRef<[u8]>)` calls ssh-cipher's `Cipher::decrypt`), and a call whose arguments are the caller's types is followed into the callee's generic body, as are the closures and `async` bodies built there, outside the standard library. The statics those bodies name are roots too, for what their values hold. A trait method called on a type parameter has no body to follow: its type is the caller's. The independent review found the dependency case, where the code behind a library's generic API was reported as only compiled. The per-item scan, which normally keeps only calls whose generic arguments are concrete, keeps in these functions the calls into crypto crates whose types are the function's parameters. `Sha256::digest(d)` with `d: impl AsRef<[u8]>` is SHA-256; `a.encrypt(n, m)` on the caller's `A: Aead` and `v.shuffle(rng)` on the caller's generator are unknowns, "a type parameter of the library's generic API: its callers choose the type". A call on a type of a crypto crate that holds the caller's parameter is named as far as that type says: `sk.sign(msg)` on an `ml_dsa::SigningKey<P>` is ML-DSA with the parameter set open (and no quantum security level, which is the set's), `ecdsa::SigningKey<C>` ECDSA on a curve not named, because the knowledge base marks a type's parameter `required` only where the type is the entry's algorithm with such an argument alone (`cbc::Encryptor<C>` is AES-CBC for an AES cipher, and an encryption of unknown algorithm for a caller's `C`). The tenth batch's lupine-sign 0.1.2, a library of such wrappers, had its ML-DSA and SLH-DSA signing and verification reported as unknown operations while the entries of those key types were marked so (`regress/analysis-200`). The same holds for a key read through the standard library: `SigningKey::<P>::try_from(bytes)` and `bytes.try_into()` call `core`'s function, and the scan kept in a generic function only the calls whose function is a crypto crate's, so the two were left to the boundary check, which cited them as unknown; the rule that makes the standard library's constructor or conversion of a crypto type a site is the same in a generic function as in an instance now (`regress/driver-55`: the setup of SLH-DSA or of ECDSA, the parameter open). Where the library instantiates the function itself (`tag_sha256` calling `tag::<Hmac<Sha256>>`), the instance's algorithm stands alone, as for any per-item site an instance covers. The held-out rustic_core found this: `ReadSubsetOption::apply_with_rng(packs, rng: &mut impl Rng)`, reached only through the generic `Repository<S>::check`, had its `shuffle` dropped.
- **Edges.** The walk follows:
  - calls; a call of a declaration without a body (`extern "C" { fn f(); }`) goes to the function a crate of the build defines under that symbol name (`#[no_mangle]`, `#[export_name]`), as the linker resolves it, and nowhere when none does (a C function);
  - function items turned into pointers;
  - closures and coroutines (`async`) built; an `async` closure too, whose type the compiler's stable interface cannot describe yet (the driver reads every type's kind itself, building that one from the compiler's own; a lint forbids the interface's call), so a type holding one is coerced, called and walked as any other: the stream of `stream::unfold(state, async |s| ..)` boxed as a `dyn Stream`, the methods only that object calls, the closure's body under the call that builds its future; a closure or `async` block a function builds and also calls or awaits is reached from where the function builds it, whichever of the two the blocks of its state machine have first (they are not in the order of the source);
  - drop glue;
  - statics named;
  - the vtables of trait objects (below);
  - the formatting machinery, as a case of the pointers above: `format!` and `{}` build `fmt::Argument`s holding a pointer to the `Display` or `Debug` impl they print, which matters for error types that format themselves.
- **Stop crates** (section 4.1) are entered only to learn which crates run. The one way code could run without the walk seeing it is a stop crate calling back into a type it does not own through a trait it models (a program's own `Digest` impl handed to `pbkdf2`). That is hand-rolled cryptography, out of scope, and the check against the linker (section 5.6) would show it; none remains in the corpus. bcrypt-pbkdf, which runs Blowfish this way, is itself modelled as the construction it is.

The standard library's instances are walked too, but its MIR carries no source positions: a call it makes into the crypto set (`Option::unwrap_or_default` running orion's `SecretKey::default`) is recorded at the walked code's call into the standard library that leads there (section 6.10).

Sites inside walked instances become `reachable`. The walk also records what it reached (`Reach` in the facts): the reached functions and statics, and which crates' code runs. The analysis uses these to decide whether a value stored somewhere can really reach a call. A member only stored by code no entry point reaches does not count.

Each binary is walked on its own, from its own `main`, and so is a workspace library's public API. That is what makes **artifact attribution** possible: an occurrence is tagged with the artifacts whose walk reaches it, an asset with the union of its occurrences' tags, and the document lists the artifacts walked. The tags appear only when a run has more than one artifact. One nuance: a member reaching a shared function from one binary's code is tagged with every artifact that reaches the call, not only that binary; the tags may say too much, never too little.

**An upper bound.** Reachable means reached by this walk, which errs towards reaching: a trait-object method is released for every coerced type once any call through that trait, or any escape of such an object, is seen (below), and a future's body counts as run where the future is built. So a vtable method no code calls, an `Arc<dyn Trait>` built and never called, or an `async` body never polled is `reachable`; `present` means compiled and certainly not reached. The check against the linker (5.6) bounds it from the other side. The second independent review measured it: on realapp, whose `main` only builds rustls's ring provider, 419 of 560 occurrences are reachable.

**Trait objects** need care. When code coerces a value to `dyn Trait`, the vtable makes all of the type's methods for that trait callable. A naive walk would treat all of them as reached at the coercion. The walk instead defers them until such an object *may be called*. That happens when:
- a call through `dyn Trait` appears anywhere in the walk;
- the program hands an object of that trait to code it does not walk (the standard library, a stop crate, a foreign function, a pointer);
- the object appears in a root's signature or a function's result.

A closure that is only boxed into a `dyn Fn` is deferred the same way.

> **Why defer?** A type coerced to `dyn Debug` for logging should not make its `Drop` or its crypto methods "reachable" through a `dyn Hasher` that nothing ever calls. Deferring keeps such code at `present`. Releasing the methods as soon as any call, or any escape to code we don't see, is possible keeps the walk sound. This is the classic *rapid type analysis* idea, applied to vtables.

The walk has a size limit (`RCBOM_MAX_INSTANCES`, default 2,000,000): a guard against a walk that never ends, not a budget. It was 200,000 until atuin (774 packages) and rustic-rs showed that real binaries walk more: their runs stopped there, said so, and the walk check counted tens of thousands of linked functions the walk had not reached. If the limit is hit, the run says so (`truncated`), and the analysis does not treat "not reached" as "dead".

### 5.6 Checking the walk against the linker

The walk decides what is `reachable`. If it missed an edge, code that runs would be reported as merely `present`, and nothing downstream would notice. So the walk can be checked against an independent source of truth: **the linker**, which keeps exactly the code the artifact contains. `cargo cbom --check-walk` does it; it costs a second build, so it is a flag.

The CLI builds each binary once more, without the driver, unoptimised (so little is inlined) and with v0 symbol mangling (whose names carry full paths and generic arguments). It reads the binary's defined function symbols and subtracts every instance the walk reached, the compiler's shims it went through included (drop glue, a closure's `call_once`). What remains is **linked but not walked**. Each symbol is classified by the crate that defines it, which the v0 name encodes: the crate of the item, of the impl for a method, of the trait for a shim of a trait method.

The second build has to compile the code the first did, or two programs are compared. So it runs the compiler through the CLI itself (cargo's `RUSTC_WRAPPER`), which hands on each unit's arguments as cargo and the project's own flags give them and adds, at the end where they count, opt-level 0, v0 names, and debug assertions and overflow checks as the unit's own level implied them: the compiler takes these from the optimisation level where nothing sets them, and cargo relies on it, so a unit forced to level 0 alone gains the code only its `debug_assert!`s call. cargo-deb showed both ways to get this wrong. Its manifest optimises serde_json and rayon-core each on its own: a profile setting did not reach them (in the optimised serde_json two functions of the same code were one, under both names), and a flag that forced the level alone turned rayon-core's assertions on (`WorkerThread::local_deque_is_empty` linked, which only a `debug_assert!` calls), and replaced the flags a project configures. The fixtures `regress/driver-41` and `driver-42` hold these, the second with a dependency whose assertions the manifest turns on and a `cfg` the project's flags set. The second build can fail where the first did not: a check does not link, and unoptimised code needs more memory (x0x 0.48.1's library of 40,000 lines had the compiler killed at 9 GB on a machine of 16). The analysis is done by then: the CBOM is written without the check and says so (`rcbom:run:walk-check=not run: ..`), and the run fails after it (`regress/driver-47`, a binary naming a native library that is not there).

| class | meaning |
|---|---|
| entry | `lang_start`, the standard library's glue around `main` |
| std | the standard library and the compiler's shims, whatever types they are instantiated with |
| modelled | a stop crate or a crate implementing one: the walk does not enter them |
| constructor | an enum variant's or tuple struct's constructor used as a function |
| uncalled object | what only the methods of trait objects nothing uses reach: a `Box<dyn Buf>` the build makes and hands to code that never calls it keeps its type's `Buf` methods in the binary through its vtable, and what only they call. The walk follows them after it ends, for this class alone; their sites stay `present`. Named in the property where there is any |
| behind a constant | what only code behind a branch on a constant reaches: `match T::KIND { Kind::Timed(n) => f(n), .. }` in the instance of a `T` whose `KIND` is another variant. It never runs, the walk leaves it out, and an optimised build leaves it out of the binary; the check's build, without optimisation, does not fold a match on a constant enum and compiles it (the closure of arrow-array's `as_time::<T>` in 26 instances under noetl). The walk follows what the dead blocks of the bodies it walked name, whole, after it ends, for this class alone; their sites stay `present` (`regress/driver-50`). An instance there the compiler gives no body for is followed to the function the build defines under its symbol only where it is a declaration of an `extern` block: a constructor passed as a function (`.map(Some)`) has no body to give either, and that of a generic type no symbol without its type arguments, which stopped the compiler in the driver on iroh-services 2.0.0 (`regress/driver-57`). Named in the property where there is any |
| kept with a section | what the linker has for the sake of a section. It keeps or drops an input section whole, and keeps what a kept section refers to. The compiler gives each function a section of its own, so a function linked is one that kept code refers to, unless the source names the section (`#[link_section]`): zstd-complete 0.3.0 places its optimal parser in `.text.sorted.030.ruzstd.opt.parser`, and the instances that only compression with an attached dictionary calls are in the binary of a program that never attaches one, with those it does call, and with them what they call in turn (forty-two functions in revault_migrate_v2 0.1.1, v3 and v4; nothing the binary runs calls any). The check reads the objects the linker was given, the archives of the build's libraries (a binary's own crate is compiled from its entry points on and holds no function nothing of it refers to): a function in a section that also holds a walked one, and one that such a function refers to by a relocation in its code (the section of the object it names, or a name another object defines), in every object that defines it. Of these the linker shows nothing either way, and neither does the check: a walk edge missing into one of them is not seen. Named in the property where there is any (`regress/driver-59`) |
| other | a crate that is neither the program's nor a crypto one, and calls no crypto crate |
| **gap** | anything else: the program's crates, the crypto crates, and crates calling into one |

The run's `rcbom:run:walk-check` property gives the counts per binary, and the gaps are listed on standard error. The target is zero gaps, and each gap is a missing walk edge, so a bug. The root for `Termination::report` (section 5.5) was found this way: rage's error types' `Debug` and `Display` impls were linked and not walked. On the corpus's binaries (rage, rage-keygen, jwt, xh, realapp) no gap remains. Nor on the 351 binaries of the fixtures, where `cargo xtask e2e --walk` runs the check on each (the probes of the check itself run it on every e2e).

Why may `other` be left over? Code there that reached the program's code or a crypto call would make that code linked and not walked too, and so a gap itself. What `other` holds on the corpus is a handful of `Box<dyn ..>` dispatch impls in xh's HTTP stack.

Some nuance in the comparison: an instance shared between crates lives in one crate's object code but may be walked from another, and some small functions are inlined even without optimisation. So symbols are compared by demangled path and generic arguments, with crate hashes stripped (the two builds hash the dependencies differently), never by object file. A trait object's associated-type bindings are compared in the order of their names: the compiler orders them by a hash of their definitions, which the two builds compute differently, so `dyn Service<Req, Response = R, Error = E, Future = F>` in one build is `dyn Service<Req, Future = F, Error = E, Response = R>` in the other (miniserve's actix services showed as 38 gaps until the comparison did this).

> **Why the linker?** It is the one component that must know precisely what code is in the artifact. Its view is an over-approximation of what runs: the linker keeps code that is referenced, even if no execution calls it. That makes it the right yardstick for a walk that must never be *smaller* than what runs.

### 5.7 The facts

The driver writes one JSON file per compiled unit: its sites, links, reachability and, for the crates the knowledge base covers, their structs' field names and enum variants. (A boundary model names a field like `Header.alg`, and field indexes change between versions.) The analysis reads the facts of every unit together, so a value stored in one crate and read in another is linked across them.

**Two crates of one name.** A build may hold two packages whose libraries have the same name: two versions of one package (rcgen 0.13.2 and 0.14.10 under raddy-http 0.8.0, rustls-webpki 0.101 and 0.102 under apple-codesign 0.29.0, both `webpki`), or two packages that name their library alike. The compiler prints both by that name and the links join by path, so the functions of one would be the other's too: what one version passes and returns was attributed to both (`regress/analysis-202`: `old::alg()` and `new::alg()`, of two versions of one package, each gave both versions' algorithms). Where two packages of the build share a library's name, the CLI says which names, and for each package of such a name its identity and its directory (`RCBOM_DUP_CRATES`), and the driver writes each crate of such a name with its package's identity wherever the facts name it: `rcgen__rcbomv<sixteen digits made of the package's name and version>::KeyPair::generate_for` (`rcbom_facts::alias`, `identity`). The identity is a package's, not a compilation's: cargo compiles a package twice where a build script or a procedural macro uses it too, and the two compilations are one crate to the analysis, as those of any other crate are (told apart, each position of the package's code was reported twice: `regress/analysis-204`); the driver knows the package of a crate it sees by the directory its root file is in. Which crate a printed path means is not read off the text. Where the compilation sees one crate of the name, it is that one; where it sees several, it is the only one of the name among the crates the path names by the compiler's own data: the item's crate, the type and the trait of the impl it is in, its generic arguments. Three things keep this from being a renaming that may miss a place:
- *The knowledge base's crates keep their names.* Its entries are compared with the names the facts write, so a crate it may name, by its library or its package (`Kb::names_crate`: any word of its data's values that is no prose and no method's name), is never given an identity. Two versions of rustls in one build are one `rustls` still (README, Limitations).
- *What was written is read back.* After a unit's facts are written, every string of them is read again for such a name without an identity (`rcbom_facts::bare_in_facts`; the source's own text apart: lines, macro names, a type as the compiler prints it for a reader). One that is there was written by a place the renaming does not cover, or names two crates of the name at once (`both::<fn() {wrap::alg}, fn() {wrap::alg}>`, `regress/analysis-203`), or is of a crate whose package the driver did not find by its directory. The unit then says so (`CrateInfo::unaliased`), and the analysis reads that name without its identities in every unit: one crate again, as before. `RCBOM_DEBUG_BARE` prints the string and its key.
- *The CBOM names crates as the source does.* The identities are taken out of every string of the document, and an occurrence whose text named such a crate says which package it is of in a tag after its others: `[crate rcgen: rcgen 0.14.10]`. The verifier reads the tag to look for a function's text in that package (8). What the document shows does not depend on the identities otherwise: a long name is shortened by its length as shown, and two places a value may come from that read alike, a function of each version (`key: computed (wrap::key)`), are said once, the tag naming both packages (`regress/analysis-204`). The boundary list (`--boundary-list`, 6.10) and the log say a name the same way, the tag after the name: the calls two versions' functions of one path make are two rows, `wrap::made [crate wrap: wrap 1.0.0]` and `wrap::made [crate wrap: wrap 2.0.0]`, where the name alone would read as one row written twice.

With every position the driver also writes what the compiler records of where the code is, for the verifier (8): the item it is in, named where and reaching to where; for a macro's code, every expansion it is in, innermost first, each with its invocation, a fingerprint of the invocation's column in its line, and its definition (every one: a macro that invokes itself for each token it is handed, async-stream 0.2's `dispatch!` in the base58-monero 0.2.1 of wagyu-bitcoin 0.6.3, is as many expansions deep as its crate's recursion limit lets it be, 256 there, and a record that stopped at sixty-four ended in the macro's own code, short of the invocation the occurrence is cited at: `regress/driver-58`); for a step of an instantiation chain, how the code there reaches the function (a call and the function it names before it is resolved, a value dropped, a closure built, a function made a pointer, a value made a trait object), how its text starts and its fingerprint; for an item with no identifier (a closure, an `async` block), how it starts and its fingerprint; for a position written inside the invocation of a procedural function-like macro, that invocation (`in the input of macro hashed! at <span> line #.. defined F:L-L`), and for one inside the invocation of a declared macro whose code invokes a procedural one, that invocation and each it leads to (`in the input of macro via! at .., which invokes macro hashed! at ..`). The last is what the compiler keeps of code such a macro writes with the span of a token it was handed: nothing in the code says a macro wrote it, the token is the source's, or the declared macro's that hands it on. The compiler does record every expansion of the crate, and those of function-like macros of crates loaded for their macros only are read from it, each with the invocations it is in (it has no list of them to give but the one it prints, a line for each, which is counted; a list that reads otherwise stops the driver). A token a declared macro hands on twice has the place of the second macro's metavariable and no expansion: the driver takes the expansion from the code around it, or from the compiler's table of metavariable spans (`names::written`, below under the verifier). A path a macro writes from a fragment it is given (`$ty::new()`) is at the span the compiler gives it, but for one case: inside a procedural macro that hands the fragment's own tokens on (`paste!`), the compiler joins the type's token, written at the invocation, to the macro's `::new` by the first place the macro writes `$ty`, the one place it records, and the span runs from there over the lines between; the driver places the path at the writing of the fragment from which the text to the span's end is one path naming the function (`regress/driver-52`). An item a macro defines is recorded as that macro's by the expansion the compiler keeps of its definition, not by the spans of its tokens, which a procedural macro sets as it likes; but not an item of a module that an invocation only declares (`cfg_rt! { mod task; }`), written in a file of its own: the compiler has all that file holds as defined in the expansion, and the macro writes none of it. Of another crate's items the compiler keeps that expansion for modules, types, traits and impls only: an item in one of those a macro defines is that macro's, and a free function is the macro's whose expansion its header is written in (hpke-rs-rust-crypto's `implement_aead!(aes128_seal, ..)`, walked from openmls_rust_crypto: the function's name is the invocation's and reads as the source's own, its `fn` is the macro's). Each unit also lists the crates it is compiled against by name and id: one name can be two crates of a build. What a site carries of its source is bounded, whatever the file: its line whole up to 4,096 bytes, and of a longer one the 160 bytes to each side of the position, with `…` where the line goes on. A build may write a table into a file of one line (libsecp256k1's precomputed points: 49,152 calls on 4.7 MB), and each call would carry the megabytes; positions are read from the file's line table for the same reason, not through the compiler's display column, which reads the line up to the position (`regress/driver-53`). The verifier cuts the same text from the source it reads and compares; and a position in a file an item takes in by `include!` is inside that item only where the item's own code holds that `include!`, naming the file.

---

## 6. Inside the Analysis: From Facts to Findings

The analysis (`crates/rcbom-analysis`) is ordinary stable Rust. It reads the facts and the knowledge base and produces occurrences, then assets.

### 6.1 Binding and reachability

First, every crate in the build is bound to the package it comes from. This matters because two packages can have the same library name: the package `md-5`'s library is called `md5`, like the package `md5`'s. Then the analysis computes which statics are reachable (those that reachable code names, transitively) and collects every binary's reached functions.

### 6.2 Matching sites

Each site is matched by kind:

- **Typed calls**, where the type is the algorithm (`Aes256Gcm::encrypt`, `Hmac::<Sha256>::new_from_slice`). The asset comes from the `[[type]]` entry and the call's type tree. The SHA-256 inside `Hmac<Sha256>` becomes a component occurrence.
- **Functions and constructors.** A method whose parameters were fixed by a constructor takes them from the constructor that built its receiver. For example, `Argon2::default().hash_password(..)` is Argon2id with the default costs. A value a constructor made also names the call it is passed to (`key.sign(Pkcs1v15Sign::new::<Sha384>(), ..)`), in the same function or from another one: read from a field another function stored it in, passed by the function's callers, returned by a function of the program. From elsewhere, only when every value the links find for it is such a constructor's call and they agree; a field two constructors are stored in leaves the call at its family's name. A verification whose parameters are the stored hash's (`verify_password`) is named by the constructor of the receiver that made that hash, when the hash is the result of a hashing call in the same function.
- **Descriptor calls** (ring, aws-lc-rs), where the algorithm is a value passed to the call. The *value search* finds which descriptors can reach the argument (section 6.3). A descriptor's entry may read parameters from the call it is used at (`call_params`): ring's `pbkdf2::derive(PBKDF2_HMAC_SHA256, iterations, salt, secret, out)` is `PBKDF2-SHA-256-100000-32` where the call gives its iteration count and its output's length, and `PBKDF2-SHA-256` where it does not.
- **Boundary models** (jsonwebtoken). `encode(&header, ..)` signs with `header.alg`. `decode` verifies with `validation.algorithms`, narrowed by the key's family: an RSA key verifies only RS\*/PS\* tokens. The model follows those fields across functions as it follows any value.
- **Static sites**: a descriptor named directly, or a static leading to descriptors (a table of digests, a rustls cipher suite).
- **Protocol calls** (`ClientConfig::builder`): a TLS asset with the versions, suites and groups the build offers. The occurrence is marked as configuration, not a connection.
- **Parts**: at each *use* of an algorithm whose family has parts, the parts become component occurrences.

A type the knowledge base does not name is looked through for the types it holds only when it is no algorithm of its own: a trait crate's wrapper (`digest::core_api::CoreWrapper<T>`, `cipher::StreamCipherCoreWrapper<T>`, `digest::CtOutput<T>`), the standard library's, the program's own. A crypto package's type is not: `cmac::Cmac<Aes128>` is a MAC the knowledge base cannot name, not an AES-128 block cipher, and `rsa::pkcs1v15::SigningKey<Sha256>` of a version it does not cover is no SHA-256 hash. A call on such a type is an operation of unknown algorithm naming that type (6.4), never a set-up of what is inside it.

### 6.3 The value search

For descriptor calls, one function (`search.rs`) answers: *which algorithms can this argument be?* It reads the call's own code first: the argument's origin tree, covering branches (`if c { &SHA256 } else { &SHA512 }`), fallbacks (`unwrap_or(&SHA512)`) and container contents. Where that answer depends on something outside the function (a field, a parameter, a returned value), it continues through the links.

The search's central property is that **its match on `Origin` has a case for every kind of value**, and each case does one of two things:
1. it follows the value by a modelled rule. Standard-library calls are followed only through a table of their semantics (`Option::unwrap_or` returns the receiver's value *or* the default). An unlisted std function is never assumed to "pass its argument through";
2. or it records a **gap**, with a reason ("a field of `T` the analysis does not follow", "the search hit its bound").

A gap is never ignored. It becomes the unknown beside whatever members were found ("other algorithms than these may reach the call: ... is not followed").

The search is bounded in every dimension, and each bound is a gap of this kind: the values found per lookup (256), the lookups chained (10 deep) and made per question (4,096), the size of a value (1,024 origins), and the values looked into for one field of a value that calls wrote, each through the one before (512, 64 deep: past that the field is the field of the value as it stands, which keeps what is in it and narrows nothing; unbounded, the walk ended apple-codesign's analysis by overflowing its stack). The last is needed because the search puts a call's arguments in place of a function's parameters, function after function, so a value grows with every hop while the driver's own bound holds only for the origins it writes. On pgp, whose packets are serialized through one trait some forty types implement, the buffer a signature is hashed from resolved to sets of 256 values of megabytes each, and the analysis ran out of 15 GB of memory; bounded, it takes eight seconds. Answers are kept (`LinkIndex::memo`) up to a fixed size and found again past it.

> **Why insist on this?** Early versions had code paths that read "not recorded" as "not there": a list of handled cases with an implicit `_ => nothing`. Every such path eventually dropped a real algorithm on some program. The fix was not to add cases but to change the default: anything not proven becomes an explicit unknown. We call code with the old default a *closed-world default*. When the tool gets something wrong, the fix is to find the code point with such a default and make its default the unknown, rather than adding one more handled case: the next program would only need a neighbouring case.

### 6.4 Operations and unknowns

The knowledge base lists the calls that *perform* an operation (`[[operation]]`): hashing, encrypting, signing, deriving. For every reachable call to one of them, the CBOM contains an occurrence. If the search found algorithms, they are the members. If it found none, the occurrence is an **unknown** of that primitive, with the reason. For example: "a parameter, whose arguments name no algorithm".

A call that is not itself an operation but sets one up (`UnboundKey::new`, a `Params` constructor) gets no unknown occurrence of its own. Its members say instead that they may not be all the algorithms involved.

A call into a crypto package the knowledge base does not model, made from outside the crypto layer (the program, or a dependency that is no crypto package), is cited as an operation of an unknown algorithm: openssl's `sha256`, tiny-keccak's `finalize`, curve25519-dalek's `mul_clamped`, orion's `SecretKey::default()`. What it does is not known ("what the call does is not known"), but for the use its method names (`encrypt`, `sign`); a name that says nothing without a modelled type (`finish`, `finalize`, `write`: the `[unmodelled]` `generic_methods`) names none there, as age's `StreamWriter::finish` ends an encryption. A constructor or a conversion is cited too: orion's `SecretKey::default()` draws a key, age's `to_public` computes one. So is a standard-library trait's method a type of such a package runs (`<SecretKey as Default>::default`). Not cited: a step of a stream (`update`, `write`: the `steps`), whose operation is the call that ends it, and a call into a relay (`relays`), a crypto package whose own calls are no operations: tokio-rustls and hyper-rustls wrap rustls, whose operations are cited in rustls, and rustls-pki-types, rustls-pemfile and rustls-native-certs are types, parsers and loaders of PKI data. Calls between crypto packages (openssl's into openssl-sys, age's into age-core) are the internals of what the program asked of the outer one, and count only where their method names a use. The second independent review found a closed version of this rule dropping operations (five in a program calling openssl and tiny-keccak, and the X25519 agreement of a Noise library), the third the setup exceptions it then had dropping key generations (orion's `SecretKey::default()`, openssl's `PKey::generate_ed25519()`).

An API of a crate the knowledge base models, at a version it covers, that the knowledge base does not name is an unknown where its name is a use ("an API the knowledge base does not name"). Any other such call is a gap in the knowledge base, which the boundary check (6.10) cites itself as an operation of unknown algorithm until an entry names it or an `[[aside]]` says it is no operation: a covered crate's API is the knowledge base's to describe, and a missing description gives an unknown instead of dropping the call (p256's `ProjectivePoint * Scalar`). rand 0.9's free `fill` was such a gap, named since.

A package the knowledge base models at a version it does not cover (md5 0.8, ed25519-dalek 3, password-hash 0.6) is never dropped. A call into its API that the knowledge base does not list is an unknown with the reason "a version the knowledge base does not cover". What the knowledge base says the package computes scopes the use: md5's `finalize` is an unknown hash, ed25519-dalek's `sign` an unknown signature. Here a generic name counts, since the package scopes it, but a streaming step (`update`, `write`, `consume`) does not by its name alone: the operation is the call that ends the stream. The held-out dufs found this case, where 8 operations had been dropped.

Streaming steps the knowledge base lists as operations are reported, at any version: `Digest::update` and `Mac::update` are `digest` and `tag` uses beside the `finalize` that ends the stream, and ring's `Prk::expand` is a `keyderive` use beside `Okm::fill`. The labelling rules (R1.2, R1.3) count only the finishing call, so the scorers count these occurrences as unlabelled uses, never as wrong.

A draw is the call that takes the generator, whoever's API it is: rand's `seq` traits (`v.shuffle(&mut rng)`, `v.choose(&mut rng)`, `partial_shuffle`, the `choose_*` and `sample_*` methods) are `generate` uses of the generator they are given, ChaCha12-RNG for rand's thread generator. A draw from a generator that computes no cryptography (rand's `SmallRng`, `StepRng`) is no operation at all, not an unknown one; a key made with one still is.

A crate the knowledge base lists only as part of a construction it models whole is still named when a program, or a crate the walk enters, uses it on its own. Poly1305 inside chacha20poly1305 is part of the AEAD, which the walk does not enter; aes256ctr_poly1305aes calls it itself (`Poly1305::compute_unpadded`), and there it is Poly1305. GHASH and POLYVAL, which the registry does not name, are unknown MACs at the `UniversalHash` call, never dropped.

### 6.5 Sets, members and witnesses

Often several algorithms can reach one call. The CBOM then reports each as a **member** of the call's set, and says how it gets there in two places: the algorithm sentence, and a `member:` label that carries a *witness* (the function, static or coercion that shows the path).

| label | meaning |
|---|---|
| `algorithm from X in the arguments` | named in the call's own code; the only one |
| `algorithm one of N that may reach the call: X …` | one of several named here (branches, a fallback) |
| `member: fixed` / `caller, passed by f` / `object, from f` | set in this function / passed in by caller `f` / returned or written by `f` |
| `member: container, possible` | an element of a container the call reads (`v[i]` reads any element) |
| `member: type-join, possible` | a value the build stores in that field *somewhere*; not shown to reach this call |
| `member: dyn, possible` | through a trait object: one of the types coerced to it |
| `member: table, stored by static T` | read from a table that never changes |
| `one of N chosen at run time (selector: configuration)` | several values chosen by input (a CLI flag, a config file) |
| `beside others not followed` | found while other values were not followed (an unknown sits beside it) |

The set's *completeness* is explicit. With no unknown beside it, the members are claimed to be all the algorithms that may reach the call. With an unknown, they are the ones found.

### 6.6 Calls through pointers and trait objects

**Function pointers.** A pointer site's origin is followed across functions to the functions that were turned into pointers (stored in fields, statics, returned by closures). Each one becomes a call at the pointer site, with the site's arguments. If the pointer's origin is not fully understood, the site is *open*: it may call any of the program's functions of that signature that were made into pointers, and each of those gets unknown arguments.

**Trait objects.** A call on `dyn Trait` gives its arguments to the method of each type the build coerces to that trait object (`coercions`). The member is labelled `dyn`, and `possible` when several types are. The receiver itself is unknown, so a field the method reads on `self` falls back to what is stored in that type's field anywhere.

Where the trait is a crypto trait and the call an operation (`hasher.update(..)` on a `Box<dyn DynDigest>`, miniserve's upload checksum), the algorithm is the receiver's type, and the same coercions answer: the driver records the type of each struct or enum made a trait object (`coercion_types`), and each one the knowledge base names is a member of the call's set, with its coercion as witness (`receiver: one of 2 types the build makes a `dyn DynDigest` of; member: dyn, possible (dyn: `..Sha256VarCore..` is coerced to `dyn digest::digest::DynDigest` at src/main.rs:12)`). Named all, they are all the call may run; else an operation of unknown algorithm stands beside them, saying how many are not named (a `Box<dyn RngCore>` of `OsRng` or of the program's own counter). The set is the build's, not the call's: the analysis does not follow which object reaches which call. A receiver is what a function that takes `self` is called on (the facts say which do, `takes_self`): a function of the trait object type that takes none (rustls's `<dyn MessageEncrypter>::invalid()`, which makes the object its record layer starts with) is no call on an object, and no type's algorithm is cited there (`regress/analysis-199`). The verifier holds a `dyn` member to that where the text says it: one cited at a path called with no argument, which has neither a receiver nor a value an object could be, is a mismatch.

**Closures behind `dyn Fn`.** A call through a `Box<dyn Fn(..)>` or a `&dyn Fn(..)` is a pointer call, whose object's origin is followed as a function pointer's is; where it leads to a closure the caller wrote, the closure's parameters get the call's arguments (`h(&SHA256, d)` with `h` the box `boxed()` returns names SHA-256 in the closure's `digest::digest(alg, data)`). The closure also keeps the call "with values not followed" the driver records where a closure leaves its function, so an unknown stays beside what is named: whether the object is called from code the analysis does not see is not followed.

### 6.7 Provenance of key material

For each argument that plays a role (`[[role]]`: key, nonce, IV, salt, password ...) the origin
tree is classified by where its data comes from:
- `hard-coded`: a literal or a static, noted when it is all zeros;
- `partly hard-coded`: a value some of whose bytes are a literal, the rest coming from elsewhere (a zeroed key buffer half of which a call fills, a constant pepper beside the user's input): no finding, since the value is not a literal. Fills through literal index ranges that together cover the buffer replace the literal (rustls's TLS 1.2 nonce: `nonce[..4]`, then `nonce[4..]`, each by `copy_from_slice`); a loop's writes (element by element, through `chunks_mut`) are not counted, so the literal stays;
- `environment`, `file` or `rng`;
- `derived`, from a KDF's output;
- `computed`, from other inputs;
- `parameter`;
- `absent`, such as an empty salt;
- `unknown`.

The classification passes through ordinary plumbing (slices, conversions, `?`, fallbacks) and across functions: a parameter is also what the program's callers pass there, each classified in its caller (`seal(&[1u8; 32], msg)` makes the key `hard-coded` inside `seal`), the parameter staying for callers outside the program or through pointers. A field read from a parameter (`&self.kdf_salt`) is that field of what the callers pass, not the fields beside it, and a caller's own parameter is named by its function (`parameter (argument 1 of kdf::enroll)`). A literal is cited by its line, and by its file when it is in another one. A protocol crate's function combining two inputs or more (rustls's `Nonce::new(&self.iv, seq)`, `iv ^ seq`) gives a `computed` value, unless all of them are constants; an algorithm crate's call is the operation, its output a function of its input. A secret that may be hard-coded in reachable code produces a finding (`rcbom:finding=hard-coded-key`). So does a generator seeded predictably (`predictable-rng`), handed to an API the knowledge base gives an `rng` role: key generation (`SigningKey::generate`, `KeyInit::generate_key`, `SecretKey::random`, `RsaPrivateKey::new`), `generate_nonce`, randomized signing and encryption. A generator handed to an API without that role is not classified.

### 6.8 Assembling the document

Occurrences are grouped into assets by name, one per registry name, with the union of their functions and parameter values. A less specific occurrence merges into a more specific one of its family on the same line of the same function (`PBKDF2-SHA-256` into `PBKDF2-SHA-256-600000-32`), and the calls it stood for stay accounted for at their own positions (6.10); at one line of generic code, what another instance of the function names is no view of this one's. A block cipher chosen as a generic function's type argument is an asset of its own only where the function uses it as one: where every algorithm the instance leads to takes it as the cipher of a mode or an AEAD (pkcs5's `cbc_encrypt::<aes::Aes128Enc>`, whose body builds a `cbc::Encryptor<C>`), the instantiation is cited for that algorithm, and no bare `AES-128` is reported that the build never runs. The relation is read from the assets themselves: the same family and parameter set, the one with a mode or another primitive. Components are linked in the dependency graph (`HMAC-SHA-256` depends on `SHA-256`). Each asset lists the packages that provide it. Layer 1 candidates are added where Layer 2 confirmed nothing. The whole document is validated against the CycloneDX 1.7 schema before it is written: an invalid CBOM is a bug, never an output.

### 6.9 What the analysis does not follow

Where a value is not followed, the CBOM says `unknown` with the reason, so these show up as unknowns rather than as gaps in the inventory:
- a `&mut` parameter re-pointed before a write through it;
- a closure that writes through a `&mut` it was given (functions have write summaries, closures do not);
- `entry().or_insert`;
- cells and thread-locals;
- pointers and trait objects made in code the driver does not scan;
- where else a closure handed out as a `dyn Fn` object is called from (6.6);
- mutual recursion;
- the search's bounds.

One thing a library's own code settles is followed: a generic function no other crate can name (a private function, a private type's method) is instantiated only by the crate's own calls and namings of it, which the driver records with the types they give its parameters (`closed_calls`). Where each gives a parameter a type that is no parameter of the caller's, a call site on that parameter is matched once per such type, as the instances would be, and says so (`` `impl Rng` is `rand::rngs::thread::ThreadRng` at every call of `..::apply_with_rng`, which only its crate makes ``). A site naming two parameters that each have several types is left to its callers: which pairs occur is not recorded. A parameter that a trait of the library bounds is settled the same way: the driver records the types the build implements the trait for (`closed_bounds`; none where an impl is for a type that is not whole, `impl<T> Tr for T`, nor where the trait has more than 64 types: hybrid-array's `ArraySize` is implemented for every size typenum names, and the list under each of that crate's generic functions was 165 MB of facts in every build with a RustCrypto crate of the newer generation), and a call site on the parameter is matched once per type (`` `D` is one of 3 types the build implements `jwt::algorithm::rust_crypto::TypeLevelAlgorithmType` for, beside those another crate may ``: the last words where the trait is one other crates can name). A call of a private function that hands on its caller's parameter whole gives what that parameter is, by the caller's calls or by the trait that bounds it (jwt's `get_hmac_with_data::<D>` in `sign` and `verify_bytes`).

Two behaviours follow from the knowledge base rather than from the analysis:
- a crypto package without entries appears as an *unmodelled* package, with unknown operations where the code calls it;
- a crate the knowledge base does not model at its boundary (say, one wrapping ring) is walked into. Its calls into ring are found and cited inside that crate, not at the program's call into it.

What the tool leaves out on purpose (other targets, tests, hand-rolled cryptography, certificates loaded at run time) is listed in the README's Limitations.

### 6.10 The boundary check: accounting for every call into a crypto package

"Never drop an operation" was, until the third independent review, a property the rules were meant to have and reviewers tested by attacking them; each review found calls a rule dropped. The boundary check makes it a property every run checks, as the walk check (5.6) does for the walk, and since the fourth review one every run keeps: a call it cannot account for is cited by the check itself.

The driver records, in every body the walk reaches, each call whose callee resolves to a function of a crypto package (the knowledge base's crates and the unmodelled crypto packages) other than the caller's own crate: by the function the call resolves to, not by the name written (`<orion::aead::SecretKey as Default>::default` is orion's), at the position a site of it would have (`Reach::boundary`). An operator's call (`point * scalar`, `Mul::mul` on a curve's types) is at the operator. Three kinds of code need more than that:
- the standard library's bodies, whose MIR has no source positions: a call they make into the crypto set (`Option::unwrap_or_default` running orion's `SecretKey::default`, which draws a key) is recorded at the walked code's call into the standard library that leads there, through standard-library code only, and named by the function called there (`unwrap_or_default`). The standard library is every crate the toolchain's sysroot provides: `core`, `alloc`, `std`, and the crates `std` is built from. A `HashMap` hashes its keys in `hashbrown`, so a map built on a crypto package's hasher (`BuildHasherDefault<SipHasher13>`) runs that hasher under `insert` and `get`; taking only the three names for the standard library left those calls out. A package of the build named like one of them (`hashbrown` from the registry) is another crate and is walked as any dependency; a function the walked code hands to it as a value (`repeat_with(SecretKey::default)`) is named where it is named;
- a wrapper package's bodies (`[semantics] wrappers`: uuid), a package that is not cryptographic but whose API runs a crypto package's operation for its caller (`Uuid::new_v4()` draws from the generator uuid's features select): a call its code makes into the crypto set is recorded where it is made, in the package, and also, exactly as the standard library's, at the call from another crate into the package that leads there (`Uuid::new_v4()` in the program, `rand::random` or `getrandom::fill` in uuid);
- a library's generic functions, which no instance shows: their calls are recorded from the per-item scan, resolved for the function's own type parameters where they fix the callee (crypto_box's `secret.scalar * public.0` on curve25519-dalek's types), else by the function named (`<D as Digest>::update`: digest's);
- a function held as a value, which is memory and no call: a table of function pointers (`static TABLE: &[(&str, HashFn)] = &[("sha256", <Sha256 as Digest>::digest)]`) is called through a pointer taken out of it, and no call names the function. The walk reads a reached static's value, and that of the constants a walked body uses, as the program holds it (the function pointers in it, through the memory it points at; not a vtable's methods, which are their coercion's). Each function of the crypto set there is looked for in the code that made the value: the holder's own, and this crate's constants and `const fn`s it is computed from, read apart from the scan that makes the sites. Where code outside the function's own crate names it, that naming is a call of the check: cited by the naming's occurrence, or by a call through a pointer that names it there (`called through a function pointer to .. named at ..`), else by the check itself, by the knowledge base's name for the function (`held as a value here: ..`). A function that code does not name came with the value of another crate's static or constant it names instead (`md5::TABLE[0].1`, were md5 to export a table of its functions; a static of the program's other crate): the walk reads that item's value as its type says (references, slices, the fields of structs and tuples, every variant of an enum, the statics it points at), and each function of the crypto set in it is a call of the check at the naming of the item. Not one behind a private field of a type the crypto set defines: only that crate's code reads it, and what it calls through it is its own, as a call between its functions is (the functions inside aws-lc-rs's `aead::CHACHA20_POLY1305`, which its `seal` calls). Such a call is cited by an occurrence of the function as the item's own code names it (that naming, or a call through a pointer that runs it), else by the check, where the item is named (``held as a value in `md5::TABLE` named here: ..``);
- whose code the caller runs for: an algorithm's, when it is an algorithm crate's or a crate implementing one, or is reached only from such code (p384's `Scalar::random`, which only elliptic-curve's `SecretKey::random` calls); a crypto package's, when it is one's or is reached only from crypto code (nom's parser instantiated by age with age's closure); else the program's. The program's own code is the program's whatever calls it (a function handed to ring's `agree_ephemeral` as its key derivation). Every caller of every instance is kept for this, so the answer does not depend on the walk's order.

Each call carries which call it is (`CallId`: the call's whole expression and the function it names), as its site does. The analysis then accounts for each call: it is cited when an occurrence made from the call's own site is at its position (two calls at one position, `generator() * s` or two calls of one macro, are two), or it needs no occurrence for one of these reasons, each stated in the knowledge base or by the CBOM's contract:
- `entered`: a protocol crate (rustls, jsonwebtoken), whose code the walk enters; its own calls into the algorithm crates are calls of the check in turn;
- `internal`: a call made for the crypto layer: into an algorithm crate from an algorithm's implementation (the code of an algorithm or trait crate at any version, p521 0.13 into elliptic-curve; a crate implementing one; subtle's generic code run on curve25519-dalek's field elements), into a package without entries from another crypto package's code (openssl into openssl-sys, age through nom), or of a crypto package's own closure by the dependency it was handed to (a runtime, a parser combinator), the call making the closure being checked itself; a crypto package's calls into the algorithm crates are cited inside it;
- `relay` (`[unmodelled] relays`), and `step`: a step of a stream (`[unmodelled] steps`, and the methods of the stream traits, `io::Read` and `io::Write`), whose operation is the call that made or ends the stream;
- `awaited`: a future's body polled where it is awaited (`listen(..).await`), the call of the `async fn` that made it being the call into the package, checked itself;
- `named`: a function reaching the call as a value (`Some(blake3::hash)` called through a closure's parameter, `repeat_with(SecretKey::default)`), cited where it is named;
- `not crypto`: a draw from a generator that computes no cryptography (`[unmodelled] not_crypto`: `SmallRng`), as the analysis takes it;
- an `[[aside]]` kind: what the knowledge base says is no operation and sets up no asset, by trait or by a crate's path, each with its reason: `view` (`AsRef`, `Deref`), `copy`, `format`, `wipe` (a destructor, `Zeroize`), `error` (the functions of a type that implements `core::error::Error`: its constructors and conversions, also the `From::from` a `?` runs; which types those are is read from each crypto crate's own impls by the driver, `CrateFacts::implementors`, so the rule holds for a package the knowledge base has never seen), `encoding` (SEC1, PKCS#8, DER, a key's numbers, a hash as hex), `public half` (a key pair's public key, from the private key cited where it is made), `setup` (a nonce, the associated data, a key from its bytes, a context: the operations made with them are cited), `accessor` (a descriptor's lengths, an output read after it is computed), `generator setup` (a generator or a distribution made: its draws are cited), `comparison` (two values compared, `PartialEq`, `ConstantTimeEq`, ring's constant-time comparison of a tag already computed), `table key` (a value fed to a hash table's hasher, `Hash`).

A call the standard library or a wrapper package makes for the program has no site of its own at the program's call, so the check cites it there. When the knowledge base names the call made as an algorithm's function (a `[[fn]]` entry: `rand::random` is a draw from ChaCha12, `getrandom::fill` from the operating system's generator), the occurrence is that operation, `run for this call by `uuid::..::new_v4`: `rand::random` of rand 0.10.3` (counted as `cited by the check by name`, verdict `named` in the list). So it is when the knowledge base names the type the function called is a function of (a `[[type]]` entry, matched on the callee's self type with its arguments, `BoundaryEdge::self_ty`): `<SipHasher13 as Hasher>::write` and `finish` under `map.insert(k, v)` are SipHash-1-3's `tag`, and the `Default::default` that made the hasher there is its setup, as each would be were the call written in the program. The occurrence says which type (`.., a function of `digest::core_api::wrapper::CoreWrapper<md5::Md5Core>``), since the callee's path may name only its impl's parameters (`<CoreWrapper<T> as Default>::default` under `Box::<Md5>::default()`). The verifier checks that the function called there is the standard library's or a wrapper package's and that the knowledge base names the call made as that asset, by a `[[fn]]` entry or by the `[[type]]` entry of a type its self type names. Otherwise it is an unknown, as any call the check cites itself.

A call neither cited nor excused is cited by the check itself: an operation of unknown algorithm of the callee's package at the call, `algorithm unresolved: the boundary check: ... a call nothing else in the CBOM accounts for: what it does is not known` (p256's `ProjectivePoint * Scalar`, curve25519-dalek's `&point * &scalar`, aws-lc-rs's streaming cipher), with the use an `[[operation]]` gives it when one names the call (ssh-key's generic `SshSig::sign` calling `Signer::try_sign` on its type parameter: `sign`). So nothing the walk reaches is left out of the CBOM, whatever the rules above miss; what the knowledge base does not name is an honest unknown. The CBOM states the result (`rcbom:run:boundary-check`: the calls, how many are cited, how many the check cites itself, how many are excused and why); `cargo cbom --boundary-list FILE` writes every call with its verdict, one per line (position, `cited`, `unknown` or the reason, callee, its trait, the calling function, on whose behalf), so each excuse can be read. The analysis takes its own decisions not to cite from the same knowledge-base facts, so a call it leaves out for another reason is one the check cites.

What the check found: its first runs (third review) found rustls's QUIC header protection (`HeaderProtectionKey::new_mask`, an AES or ChaCha20 operation on each packet, now an `[[operation]]`), password-hash's `SaltString::generate` (a draw), and every call of a version the knowledge base does not cover whose name is no use (sha2 0.11's `Sha256::default()`, scrypt 0.12's `Params::new`, now unknowns). The fourth review then broke the check as it stood in five ways, each fixed in the check: calls the standard library makes (above), a library's generic functions (above), a second call at a cited call's position, the program's function run as a crypto package's callback taken for the package's code, and operators on curve points and scalars it reported but did not cite. What it had not seen (21 November): a function named in a table behind a reference in a static or a constant and called only through a pointer out of it was in no CBOM. The driver recorded the functions named in a function's nested constants and not in a static's or a constant's, the walk does not enter a modelled crate, and a pointer in memory was no call for the check: five of the seven hashes of `regress/driver-43` were left out, silently. The record is fixed; and the functions memory holds are edges of the check now (above), so that the next naming the record misses is cited by the check, by name: with the fix taken out again, it names all five. A second case was built from the first: a modelled crate that exports its own functions as values (a table, a constant, a public field of a static). The program names none of them and calls no function of the crate: a constant's function was followed to the crate's own naming and reported, a table's element was not, and a function the knowledge base does not name was nowhere, with no call for the check to miss (`regress/driver-46`, on a copy of md5 with such items added: none of the registry crates downloaded here exports one). The check reads the value of every other crate's static or constant that walked code names (above).

What the check proves, and what it rests on: every call the walk reaches from code it walks into the crypto set, those the standard library makes on that code's behalf, and those of a library's generic functions are cited in the CBOM, by an occurrence of the call or by the check itself, or are one of the kinds above. It rests on the walk (an upper bound, 5.5, checked against the linker), on Layer 1's crypto set (a package neither its metadata, the lists nor its name show to be crypto is outside it), and on the knowledge base's word that an excused kind is no operation. Calls through a function pointer, a function-typed parameter, a generic field or a returned function are no edges: the function is cited where it is named (6.6), or where the item of another crate holding it is. Hand-rolled cryptography is out of scope, and code without MIR (a C library under its Rust bindings) is seen through the bindings' calls.

---

## 7. The Points-to Engine

The analysis described so far is the default. There is also an optional, heavier component: a whole-program **points-to analysis** (`pta.rs`, `pta_solve.rs`, `pta_unify.rs` in the driver), enabled with `RCBOM_PTA=1`.

### 7.1 What a points-to analysis does

A points-to analysis computes, for every pointer in the program, the set of places it may point to. Ours is *inclusion-based* (Andersen-style). Each MIR statement becomes a constraint between sets:

```
p = &x      ->  $x \in pts(p)$
p = q       ->  $pts(q) \subseteq pts(p)$
p = *q      ->  $for each o in pts(q): pts(o) \subseteq pts(p)$
*p = q      ->  $for each o in pts(p): pts(q) \subseteq pts(o)$
```

A solver propagates sets until nothing changes. The result covers every program shape at once: swaps, containers, closures, trait objects, standard-library internals. No list of handled shapes is needed. That is exactly the weakness of the origins analysis (section 5.3) that the engine was built to address.

The model, briefly:
- **Objects** are the locals of each analysed body, statics, constant memory, heap allocations, functions, vtables, and a special `UNKNOWN` (any value). A location is an object plus a byte offset, so different fields stay apart.
- **Calls through `dyn`** dispatch on the vtable the pointer actually holds. Calls through function pointers bind as the pointer's set gains functions.
- **Unanalysable code**: a call the engine cannot translate (no MIR, a foreign function) writes `UNKNOWN` into everything reachable from its arguments.
- **Contexts.** The program's code is analysed once. Standard-library code is analysed once per place the program calls into it, so two unrelated uses of `Vec::push` do not merge.
- **Queries.** Every call into a stop crate is a query. For each pointer argument, the engine reports which knowledge-base descriptors it may point to, whether it may be `UNKNOWN`, and how many other objects.

**Scaling** comes from a worklist solver with compact sets and cycle collapsing. Where sets grow large, objects are merged; merging only ever *widens* sets, so the answer stays sound. Past a size threshold the engine switches to a cheaper unification-based tier (Steensgaard-style): coarser, but its memory grows with the program rather than with the sets.

To see inside the standard library, the engine needs its MIR. The shipped standard library only has MIR for generic and inline functions, so engine runs build it from source (`RCBOM_BUILD_STD=1`, which uses `cargo -Zbuild-std`).

### 7.2 How its answers are used: only removing doubt

The engine is **flow-insensitive**: it ignores the order of statements. Recall the example from section 5.3:

```rust
let mut a = &SHA256;
let r = &mut a;
*r = &SHA512;
digest(a, data);
```

The origins analysis proves the answer is SHA-512. The engine says `{SHA256, SHA512}`, because `a` held both at *some* point. Neither tool is simply better than the other: the engine sees shapes the origins analysis cannot, and the origins analysis sees order the engine cannot. So the two are combined under one rule:

> **The engine only removes doubt.** Its answer is *complete* when, in every analysed copy of the calling function, the argument can only point to descriptors the knowledge base names: no `UNKNOWN`, nothing built at run time.
> - A complete answer **within** the search's members drops the members it excludes and closes the search's gaps: the unknown goes away.
> - A complete answer with a descriptor **beyond** the search's members never adds that descriptor. If the search had a gap, its unknown already covers the case. If the search claimed to be complete, the call gets an unknown: the engine has shown something the search may have missed.
> - An incomplete answer changes nothing.

> **Why never add?** Adding the engine's extra members looked attractive, because it surfaced some values the search had hidden behind an unknown. But it also replaced honest unknowns with impossible algorithms: two `&mut` pointers swapped before a write, or receivers of two different callers merged. Under a zero-misclassification bar, an honest unknown beats an impossible candidate. Adding an *unknown* where the engine finds more is the safe counterpart: it can cost precision, never correctness.

The engine is off by default because of its cost: building the standard library from source, and up to tens of minutes on large programs. Its main role is as a **check on the default run**.

### 7.3 The engine as an oracle

With the engine on, the analysis also compares the engine's answers with the default analysis's, and prints where they disagree. On any project, labelled or not, this makes the engine an **oracle** for the default analysis: it points at answers that may be wrong without anyone having written down the truth. Two kinds of disagreement are printed:

- `rcbom-pta: outside the engine: <member> at <position>`: the search reports a member that the engine's complete answer excludes. This is a *candidate wrong member* of the default run.
- `rcbom-pta: beyond a complete search: <descriptor> at <position>`: the engine's complete answer has a descriptor that a search claiming completeness does not report. This is a *candidate silent drop*, and it is why the call gets the unknown in engine runs (7.2).

Two details keep these lines meaningful. The engine is asked about the argument that carries the algorithm, as the knowledge base's operation names it: in `prk.expand(info, &AES_256_GCM)` that is the key `prk`, not the length, and where the engine cannot name it there is no verdict. And a *beyond* line is printed only where the search claims a set, at a call with members or at an operation: a getter (`alg.output_len()`) or a constructor whose use is reported elsewhere claims nothing.

`cargo xtask pta-candidates OUT_DIR… [--against OLD.txt]` collects these lines from a set of runs and diffs them against a previous list, so a review covers only what changed.

Reading a candidate needs nuance. The truth at a call is judged by two sets: `must`, the algorithms that do reach it, and `may`, those a deliberately coarse *reference analysis* would also report (`docs/suite/RULES.md`, R4). That analysis is flow-insensitive, field-based, container-smashing and context-insensitive, and it takes every type coerced to a `dyn` as a possible target. Reporting a `may` algorithm is imprecise, not wrong. The engine is finer than that reference in places: it keeps fields apart, it analyses library code per call site, and it follows the vtables that actually flow. So:
- an *outside* candidate is wrong only if the member is also outside the reference analysis's `may`. A `dyn` member of a type that is coerced elsewhere is imprecise, not wrong;
- a *beyond* candidate is a real drop only if the descriptor is in `must`. Most are the engine's own flow-insensitivity: a value overwritten before the call.

A candidate that survives this reading is a bug in the default analysis. It is fixed there, at the code point that caused it (section 6.3), never by letting the engine's answer through.

The oracle has one blind spot, and it concerns the engine itself. Where the search reports a set with an unknown beside it and the engine's complete answer agrees with the set, the engine closes the gap and nothing is printed. If the engine's answer was wrong too, a real algorithm disappears silently, in engine runs. This happened once: the engine lost the vtable of a closure behind `Rc<dyn Fn>` and closed a call to SHA-256 alone, while SHA-1 reached it through the `Rc`. So after any change to the engine, the calls whose gaps it closes are compared with the default run and read against `must`, like the candidates.

---

## 8. Checking the Evidence: the Verifier

A CBOM is only as useful as its evidence. `cargo cbom verify cbom.json` (`crates/cargo-cbom/src/verify/`) reopens every file the CBOM cites and checks each claim against the source.

> **Why a separate checker, and what it takes from the compiler.** The verifier checks the analysis, where the tool's own mistakes are made: which position an occurrence is given, which call a chain step cites, which value a claim names. It shares no code with the analysis or the driver, has its own lexer, and reads the source as text. What it does not do is find out again, from the text, where things are: which item a position is in, which macros write a piece of code, what a step of an instantiation chain is. The compiler knows those exactly, the driver records them, and the CBOM gives them with each claim; the verifier reads every span of that record and holds it to what the record says of it. Until 20 November it searched instead: it found items by their module path, expanded `macro_rules!` itself, typed receivers from their bindings. That was a second Rust front end written by hand, and Rust's source has no end of shapes: of the eighteen unseen packages that failed in the third to fifth batches, seventeen failed on the verifier misreading a correct position, and a rule added for the fifth batch accepted shifted positions in a package of the third. The compiler was already trusted for all the analysis reads; the verifier now trusts it for the same, and is independent of the analysis, not of the compiler. It shares the knowledge base with the analysis, and one function of it: how the knowledge base names a descriptor (`static_names`), so a descriptor the knowledge base names wrongly reads alike to both.

It checks that:
- the position starts a token in code (not in a comment or string), and begins a path whose last segment is the cited symbol or an import alias of it. Aliases are resolved through `use` items, re-exports, renamed dependencies and type aliases. An operator trait's method (`<P as core::ops::arith::Mul<S>>::mul`) is at its operator (`*`), and what `?` runs (`FromResidual::from_residual`, converting the error) at the `?`, unless the code names the method itself (`Pin::new(&mut fut).poll(cx)`). Where the CBOM records what an instantiation chooses (`[instantiation]`), an occurrence instantiated through it is among what is chosen there of its kind: a function may use a fixed algorithm of its own beside the one its type argument chooses (the SHA-1 of pgp's integrity check in a decryptor instantiated with its cipher);
- what the path at the position names provides the asset: the callee's crate, a type written before the function, or a type among its written arguments is a package that provides it (`Hmac::<Sha256>::new_from_slice`: hmac for the HMAC, sha2 for its SHA-256). The standard library, an interface crate and the program's own code decide nothing. Nor does the crate of a function that runs for a type its caller gives, a trait's method or a function with a type parameter (read from that crate's source), where it does not provide the asset itself: `rand::make_rng()` making a `rand_chacha::ChaCha20Rng`, `rng.random()` drawing from one;
- the position is inside the item the context names, where the compiler records that item (`owner at <span> within L:C-L:C`): the span reads the item's name, after `fn`, `static` or `const`, and the item, whole, holds the position; a closure or an `async` block, which has no name to read, starts with the text and has the fingerprint its record gives (`owner at <span> as `|d: &[u8]|` line #.. within L:C-L:C`), and holds the position from where it starts to where it ends. An occurrence several items share (one macro invocation writing two functions that each run the operation, cited once at the invocation) gives where each is named, the others by name (``owner `item` at ..``); a chain of instantiations that starts at one of the others names it, and is held to that item's record (cosmian_cover_crypt's `make_mlkem!` writes `dec` and a generic `enc` that share calls: the chain is `enc`'s). An item a macro defines is the macro's whatever spans its tokens carry (the compiler records the expansion of every definition: `#[async_trait]`'s `async move { .. }` block has the span of the `async` it was made from, a `macro_rules!` writing `fn $name() { .. }` the invocation's name): it is named in that macro's code or invocation, and the position is in the invocation, or in the item the attribute is on. In the standard library, compiled with functions put into their callers, a position need not be in the item that runs it, and is not held to it;
- the recorded line text and code text match the file;
- the claims in the details hold. "Algorithm from X in the arguments" requires X to be named in the code the argument reads: its bindings, the stores that may reach it, the statics and constants it names. No other descriptor of that primitive may be read instead (a type the file writes as one of its package's own, `hashes::Sha256` under `mod hashes;`, is none of another crate's, whatever its name). A member "from another function" needs a witness that exists and can hold it, in the program or a dependency (the standard library's are not read). A coercion is where the compiler has it (``coerced to `dyn Tr` at <span> as `text` line #..``): the span runs from a token's edge to a token's edge, starts with that text and is on a line of that fingerprint. Which type the expression there has is not asked of the text (a variable, a call's result, an alias, an expression over several lines, kdbx-rs's `Box::new(` above its `ChaCha20::new_from_slices(..)`): that is the compiler's typing. A table member must be the field the call reads, and a static no text declares by its name (a macro writes it, its invocation names it) holds what the CBOM cites in it;
- a member derived through a boundary model is a variant of the model's enum, at a call the knowledge base models, of a key family the occurrence lists, and one the program's code can put in the modelled field. A jsonwebtoken HMAC-SHA-256 at the program's `encode` is `Algorithm::HS256` reaching `Header.alg`: named by the function the label cites (a function naming only `HS384` gives no `HS256`), by the static of a table, or else in the code the call reads;
- an unknown occurrence is at an operation: a call the knowledge base lists, any call into a package that is crypto the knowledge base does not model (but a relay), or a use of the API of an algorithm or trait package that is not the program's own (a version it does not cover); one the boundary check cites itself names a crypto package of the build, not the program's own nor a relay; one it cites by name (a call the standard library or a wrapper package makes for the program, 6.10) is at a function of the standard library or of a package the knowledge base lists as a wrapper, and each call it says is made there is one a `[[fn]]` entry names as that asset, or a function of a type a `[[type]]` entry names as it;
- manifest positions are the right key in the right `Cargo.toml` table, or the right entry in `Cargo.lock`, and a library component's name, version and purl are its bom-ref's.

**The self-test** turns the verifier on itself. `--self-test` shifts every verified position by one line and by one column, and counts how many shifted positions the checker rejects. It shifts the positions in the details the same way, one at a time: where an instance was instantiated, where a pointer was named, where a type was coerced, and every span of the compiler's record (where a macro's code is written, each invocation around it, where the item and each caller are named). A checker that accepts a shifted position is too lenient, and every accepted shift is printed.

**Ranges.** Where the text cannot tell candidates apart, the verdict is a range: a method called down a chain on values of different types (`.get_ref()` three times, each another crate's: where the CBOM does not cite the neighbour as the same function, the text cannot say which call is the symbol's). The verifier then reports the position within that range rather than exactly. The CBOM's own positions always stay exact, since they come from the compiler; only the checker's verdict is a range.

**Not shown.** The checks are of two kinds. What a position, and each position its context cites, must read is in the text: a name or an alias of it, a macro's path, a manifest key, the line recorded; a text that reads otherwise is a mismatch. What a value is where it is used is not written there: which function a pointer holds, what type a receiver has, which descriptor an argument carries, whether a macro writes the function a witness names. The verifier derives it from the text as far as it follows (bindings, stores, the file's functions, tables), and where it finds another value than the one claimed, that is a mismatch (a call that reads `SHA256` where the CBOM says SHA-384). Where it finds none (a field a constructor sets, a pointer a function between hands on, a trait object behind a type alias of another file or an `impl Trait`, an algorithm a macro's invocation names, a function a macro writes), it called that a mismatch too until 21 November, and each batch of unseen packages, and then a survey written to find such code before a package did (README, Unseen packages), brought code it did not follow. Such a fact is the compiler's word: the position is verified, and the fact is printed (`NOT SHOWN`) and counted apart (`N verified with a fact the text does not show`), no mismatch. The self-test counts a shifted position or detail that passes only so as rejected, and says how many. For those facts the verifier says what the text reads at the positions cited, and no more: the claim is narrower, and the count says by how much.

**Instantiation chains and macros: the compiler's record.** An occurrence in generic code says through which calls its instance was made (`instantiated by X at F:L:C as `text``, innermost first), and each step is followed by what the compiler records of it: how the code there reaches the function (`call`; `call of `f`` where the call names another function than the one that runs, `Future::poll` at an `await`; `drop`; `built` for a closure or an `async` block; `pointer`; `object` for a value made a trait object; `constant`), where its span ends, how its text starts, a fingerprint of its column in its line (`line #3538b607`: FNV-1a over the line's bytes with a zero byte at the column), the expansions a macro's code is in, and where the caller is named. A macro's code is given the same way (`expanded from <span> as `text` line #.. (by macro chained! at <span> line #.. defined F:L-L, by macro long! at <span> line #.. defined F:L-L)`): where the code is written, then each expansion from the innermost out, with the fingerprint of where it is invoked, which is a macro's invocation with its definition, a derive's name in its attribute, an attribute, or a rewrite of the language's syntax (`await`, `?`, `for`, `async`; the driver's match over the compiler's list of them has no catch-all arm, so one a later toolchain adds does not build). The verifier reads each span: it starts and ends at a token's edge, in code, or at a documentation comment, which is a token too (the attribute it stands for) and where only a procedural macro can put code: serde's derive gives the call that serializes a field the span of the field whole, from its `///`, so a step of a chain may be there where a procedural macro writes the caller, and code a declared macro writes, an item no macro writes or a step in a caller that reads as written may not (`regress/verify-59`); so a step at a string literal, a token as well: of `#[serde(with = "module")]` on a field, the derive writes a wrapper whose `serialize` calls the module's and gives that call the span of the literal it parsed the path from, and where the module's function is generic over the serializer the call instantiates it (the Ed25519 keys of rcan 0.4.0 under iroh-services 2.0.0, a package of the fourteenth batch; `regress/verify-67`); an invocation is its macro's, and the outermost one is at the position cited; what a rewrite rewrites reads as that syntax (`.await`, `?`, `for`); neither is read so where the expansion around it is a procedural macro's, which puts what it writes at a span of its choosing (actix-web-grants' `#[protect(..)]` awaits the function it guards, and that `.await` has the attribute's span; maybe-async's `#[maybe_async]` writes `#[async_trait]` over the trait it is on, at its own span), nor is an invocation cited inside an attribute, which whatever reads the attribute wrote at the span of what the attribute holds (derive-deftly's `Deftly` invokes the template named in `#[derive_deftly(Name)]` at that name, and where a `macro_rules!` writes the attribute the compiler has no expansion of `Deftly` between the two); a definition is a `macro_rules!`, a `macro` or a procedural macro's function, which reads `fn` or, where a macro writes that function again and gives it its own line (conflate's `Merge` under `#[proc_macro_error]`), is in a package whose manifest builds a procedural-macro crate, or it is where the macro that writes it is invoked: an invocation (derive-deftly's `define_derive_deftly! { Name for struct: .. }` writes the `macro_rules!` of its template, which the compiler has defined at that invocation; it runs to the invocation's closing bracket: `regress/verify-60`), or a derive's name or an attribute (`#[derive(Stamp)]` writing `macro_rules! stamp`: `regress/verify-61`), and what is there is read as no more than a procedural macro's code is; each span lies in the definition or the invocation of an expansion around it, or in the item an attribute around it is on; the text and the fingerprints are the source's. Code that no procedural macro and no macro built into the compiler writes, in an item no such macro defines, names the symbol: by the last name of its path, whatever metavariables come before it (sequoia-openpgp's `$mode::$mode2::<aes::Aes128>::new`), or, where that name is a metavariable, in an invocation around it; a procedural macro's code has whatever span the macro gave it (a derive's call at a field's type) and names nothing. What the text is no longer asked: which function the code at a step calls, and with which type arguments. That is the compiler's resolution. Where the arguments of the call that makes an instance set up assets of the occurrence's primitive (a constructor among them: `A::hash(HmacSha256::new_from_slice(k)?, d)`), the occurrence's asset is among them, not the next line's `HmacSha512`; not so an algorithm a value brings to the call from other functions, or a part of one cited at the same position, which is whichever of them reaches the call in every instance (`regress/verify-56`: the SHA-512 of Ed25519 in a generic function four descriptors reach, under the call that passes the P-384 one).

**Names the source writes differently.** The context prints types and traits as the compiler resolves them; the source writes them through imports and aliases. A trait imported under another name is that trait, in the file that renames it (`use Kdf as KdfTrait;`) and in the files importing the new name. A type alias is replaced by what it stands for, one to three levels deep, and each level is a candidate: an alias's own names are those of the file defining it, which may be other things where it is used. A generic alias is applied to its arguments (`kem::Ciphertext<XWingKem>` with kem's `type Ciphertext<K> = Array<u8, <K as Kem>::CiphertextSize>`). An alias of the standard library a file imports is read from the pinned toolchain's sources (`std::convert::Infallible`, `pub type Infallible = !;`), and an impl header whose trailing arguments the compiler leaves out as defaults is that impl (`AcmeConfig::<!>` for `impl AcmeConfig<Infallible, Infallible>` with `struct AcmeConfig<EC, EA = EC>`). An alias only a macro of its package defines is read from what the macro's invocations expand to, three macros deep (sha3's `impl_sha3!(Sha3_256Core, Sha3_256, ..)`, whose rule writes `pub type $full_name = CoreWrapper<$name>;`). An argument of a trait written as an alias the verifier does not see through says nothing, and the trait's name and other arguments are compared. A module declared with `#[path]`, also under a condition (`#[cfg_attr(unix, path = "unix.rs")]`), is its file. An impl of a type declared inside a function or closure is named by a path through them (`<<A as T>::f::{closure#0}::Local as U>::g`). An impl for a type with a parameter in it is the impl of every type of that shape: `impl<T: ContentHash> ContentHash for [T]` is the one of `[(A, B)]`, the parameter standing for one type whole.

**As true.** A shifted detail that lands on another position can state the same fact. The self-test prints these as `AS TRUE` and counts them neither as rejected nor as accepted: a span of the record (a step, a macro's code, an invocation, a closure, a coercion) whose shifted position has the fingerprint recorded, which only the same column of a line that reads the same has.

**Where a pointer was named.** The detail of a call through a function pointer gives where the function was made the pointer, with the start of the text there and the fingerprint of its line, as every position of the compiler's record has them. It gave the position alone until a package of the eleventh batch (blue-lang-runtime 0.0.282) named one function for two types on two lines in one column, `Hmac::<Sha256>::new_from_slice` over `Hmac::<Sha512>::new_from_slice`: the self-test moved each naming onto the other's line and the verifier accepted it, the path there naming the same function (`regress/verify-57`). A naming moved onto a line that reads the same in the same column is as true, like any span.

**A parameter the function assigns.** The code a call reads is followed through the variables it reads and the stores into them. A parameter was a value from elsewhere whatever the function did with it, so `cfg.alg = &SHA512; digest(cfg.alg, d)` on a parameter `cfg` was rejected as naming no SHA-512, which the compiler's facts say is the one value there. The function's own assignments to a parameter's place before the read are read as a variable's are; one that lies on every way to the read, the parameter not touched between the two, replaces the value from elsewhere, and one after which the parameter is lent to a call does not (`regress/driver-56`, which found it).

**A call at a token a procedural macro was handed.** A position the source writes reads its callee: the name, an alias of it, the operator, the variable of a pointer. A procedural macro gives the code it writes the spans it likes, and some give a call the span of a token they were handed that is not the call: the literal of `hashed!("text")` or of `#[route("/x")]`, the name of the function an attribute is on, a field. The compiler has the call at that token, in the source's own context, and the position is right; its text shows a literal, or a name after `fn`. Such a position is verified with that fact not shown, in two places and no other. In an item a procedural macro writes (an attribute over it, a derive, a function-like macro that writes items), which the record of the item says: `owner at .. (by attribute keyed at .. defined ..)`. And in the invocation of a procedural function-like macro inside a function the source writes, which the record of the position says (`in the input of macro hashed! at ..`): the invocation reads as that macro's and holds the position, its line has the fingerprint recorded, and the macro's definition is a function of a procedural-macro crate; a macro the source declares hands its input on as the code it is, and a detail naming one is a mismatch. A token of the input that is the call (`as_is! { fn f() { Sha512::digest(d) } }`) is read as any other position. What is not read of a position verified so is what the text of a call would show: its callee, its arguments, the type it is called on. And in an item a procedural macro writes, a rewrite or an invocation the compiler records is not held to read as one where no expansion of that macro is around it: rocket's `#[launch]` over `fn rocket() -> Rocket<Build>` awaits what the function returns in the `main` it writes and gives that `.await` the span of the return type, so that a step of a chain through the poll there is at `Rocket<Build>` (l402_middleware 2.3.6, a package of the thirteenth batch; `regress/verify-63`). (`regress/verify-62`: a literal and a name in a function-like macro's input, a literal in an attribute, the name of the function an attribute is on; four positions not shown, every shifted one rejected).

**Through a macro the source declares.** A declared macro's code may invoke the procedural one: `macro_rules! via { ($e:expr) => { pm::hashed!($e) } }`. The call is then at `$e` in that code, or at a literal the code holds, or, where the macro hands a token on as it is (`$t:tt`), at the token in the source. The procedural macro's invocation is in the declared macro's code, no expansion of it is around the position, and the verifier read the position as the declared macro's writing (`the macro's code there does not name ..`, `not in code`, `position inside a comment or literal`). The record of the position is the same, made for these places too. A site written in a macro's code carries the procedural invocation that holds it there, in the same expansions (``expanded from src/main.rs:5:20-5:22 as `$e` (by macro via! at ..); in the input of macro pm::hashed! at src/main.rs:5:8-5:23 ..``). A site in the invocation of a declared macro whose code leads to a procedural one carries that invocation and each it leads to (`in the input of macro tok! at .., which invokes macro pm::hashed! at ..`); of a macro that invokes itself, tokio's `select!` once for each branch, only the invocation that is not in its own code, the others being in the definition it names. The driver finds them from the compiler's expansions: for each invocation of a function-like macro, the nearest procedural one it leads to. The verifier reads each invocation, holds each after the first to be in the code or the invocation of one before it and the last to be a procedural macro's, and the first to hold the position, or where the macro's code is written. Which of its tokens a declared macro hands on is not recorded, so the record says the position is in what the procedural macro may have been handed: one there that reads its callee is read as any other (`same!(sha2::Sha512::digest(..))`, whose macro hands its tokens to one that gives them back), and one that does not is verified with the call not shown, as in the procedural macro's own invocation. (`regress/verify-64`: six positions not shown, every shifted one rejected; the record removed, cut short of the procedural macro, or naming an invocation that is not there or does not hold the position is a mismatch.) The declared macro may be another crate's, as `tokio::select!` is: its code, and the procedural macro's invocation in it, are in that crate's file, which the build of this one reads when a position in it is asked for, and the verifier reads from the package (`in the input of macro dep::via! at src/main.rs:.., which invokes macro $crate::pm::hashed! at dep/src/lib.rs:..`; `regress/verify-68`, three positions not shown). An invocation is named only where the source reads as one, the macro's path as the compiler has it and then `!`: one a procedural macro wrote has the span that macro gave it and no text. derive-deftly's `define_derive_deftly!` writes a `macro_rules!` whose code invokes `derive_deftly_engine!` with the template's tokens, and the compiler has that invocation where `define_derive_deftly!` is invoked; named there, the verifier found no such invocation and called the two sites of the template mismatched (`regress/verify-60`, found by the full run before any of this was committed). No record is made for it, and a site of the template is read as before: a use the template writes is verified in its text, and a call the engine would put at a token that does not name it stays a mismatch.

**A token used a second time.** `first!(compute)`, of a macro whose code is `last!($f)`, whose own is `$f(data)`, both taking `$f:tt`. A token a declared macro takes as it is keeps the span the source gave it where the macro first uses it, and the compiler notes in a table which metavariable it went through. Used a second time, in a macro it is handed on to or at another place of the same macro's code (`self.0.$op(data)` in two methods the macro writes), the token is already in that table, and the compiler gives it instead the place of that second `$f` with the context it came with (`maybe_use_metavar_location` in `rustc_expand`): a call of `md5::compute` at a position inside `macro_rules! last`, in no expansion, and the same span for every invocation that hands a token on to that place. The tool cited that position as the source's, in the function that invokes the macro, which does not hold it; and of several invocations, the walk's calls and the sites did not agree on the place, so that the boundary check cited one itself as unknown. The table says the span is such a place (the same place under another context), and has the first expansion that handed a token on there. Which expansion wrote this one is told by the code around it: the call whose callee it is, the statement it is in, have the macro's own tokens, and their span is in the expansion; the one among the expansions around whose macro's definition holds the place is it (`names::written`, asked with the statement by the scan, the walk's calls and the naming of functions held as values). With nothing around it to say (the token is all of its statement, `value_last!($f)` being `$f`; or a procedural macro gave the whole call the token's span), it is the expansion the table has where every expansion of that macro in the crate comes from one invocation in the source. From several, the compiler records nothing that tells them apart, and the position is left where the compiler has it, in the macro's definition: the verifier calls that a mismatch, as it did every such token before. The site is then a macro's code as any other, cited at the invocation with where it is written (``expanded from src/main.rs:6:8-6:10 as `$f` (by macro call_last! at .., by macro call_first! at ..)``), and the verifier finds the name in the invocation. Reading the table marks what was read, which the compiler hashes into the crate's identity: the crates the driver builds are in the tool's own target directory, with no others. (`regress/verify-65`: three invocations in two functions, each cited at its own; a function held as a value.) The table is of the crate being compiled, and code of another crate is compiled here too: a generic function's, where it is instantiated. Its spans are as that crate's compilation left them, and nothing here says which of them is such a place. aead-stream 0.6.0's `impl_stream_object!` writes `self.stream.$op(..)` in two methods of its encryptor, and for every crate that encrypts a last message the call of `encrypt` was at the second `$op`, in the macro's definition, in no expansion: a step of the chain that makes the encryption XChaCha20-Poly1305 in artisan_middleware 7.3.0, which the verifier rejected (`the invocation at .. that makes `encrypt_last` does not hold 299:28`; sixteenth batch). What the table says is read from the source there: the place reads as a metavariable, a `$` and a name, which no other code of a macro's definition is (`$crate` apart), and its context is not the expansion's whose macro holds it, as it is for the macro's own code. The expansion is told by the code around it as before. With nothing around it there is no table to ask, and the position stays in the macro's definition, whatever the number of invocations. (`regress/verify-70`: a method, a function and an associated function named by a token, in a dependency's generic code, and the method in the crate's own.)

**A function handed to a macro and held as a pointer.** `val!(compute)`, of `macro_rules! val { ($f:ident) => { $f } }`, assigned to a function pointer that is called later. The call through the pointer cites where the function was named, which is the invocation, the compiler having the name at the macro's `$f`. The verifier held that position to name the function, or to invoke a macro whose code names it (`bind!(m)` with `digest::digest` in the macro); this macro's code names what it is handed. The invocation's tokens name it, by its name or by one the file imports it as. (`regress/verify-66`; found while writing the case above, on the build pushed before it, in no package.)

**An instantiation and the uses that cite it.** A generic function is one instance for each type, and the walk reaches an instance once: its uses cite the call the walk came through (`instantiated by X at F:L:C`), and every call that chooses the type has an `[instantiation]` occurrence of its own. The verifier holds the two together: an instantiation's position that the uses of an asset of its kind cite must be cited by a use of its own asset, or the algorithm it claims is not the one the function instantiated there runs. That is held among the uses reached through the same instance, which are those whose chain goes on from the position as the instantiation's own chain. Without that it failed where two generic callers reach one function for one type (jwt 0.16's `get_hmac_with_data`, called by `sign` and by `verify_bytes`, in cryptomator-rs-crypto 0.1.2, which signs with HMAC-SHA-256 and verifies with one of three boxed keys): the instance for SHA-256 was reached through `sign`, and at the call in `verify_bytes` the position was cited by the uses for SHA-384 and SHA-512 alone, each of another instance of `verify_bytes`. The probe is `regress/verify-58`. It failed a second time where the function instantiated runs an algorithm of its own of the same kind beside the one chosen: lupine-sign's hybrid signature verifies an Ed25519 and the ML-DSA of its type argument (lupine-cert 0.1.1, fifteenth batch). The ML-DSA verification for a parameter set is one instance, the walk had reached it through the verification of ML-DSA alone, and at `verify_hybrid::<ml_dsa::MlDsa87>` the uses that cite the position were the hybrid's Ed25519 ones, of the kind of ML-DSA-87 and not of it. What the uses left at a call are of does not say what the call chooses, so the rule could not call a mismatch, and it no longer does. What is chosen is read from the text first: the code at the position names a type that is the asset by itself (`MlDsa87`, by the knowledge base's types), or it is written with a type parameter of its function (`hybrid_generate_keypair::<P>`) in an instance that an instantiation of its own chain gave the asset. Then from the uses, as before: a use of the asset cites the position, among those reached through the same instance. Where neither shows it and uses of other assets of its kind cite the position (the type argument is an alias, or is inferred), what is chosen is the compiler's word, and the position is verified with that fact not shown. A use written with a type parameter is still held to what the instantiations of its chain choose, which is where a wrong instantiation shows as a mismatch. The ways an occurrence was reached are also read one by one now: details give each further way from the item it shares with the one before (`` `f::<..>` instantiated by .. ``), and they were read as one list, so that only the last way's position was ever compared. The probe is `regress/verify-69` (one position not shown, the alias; on the build before, the call written with a type parameter is the mismatch). The seventeenth batch read two more texts for it. Where the chain's call is in a package the CBOM cites no instantiation of (lupine-cert as a dependency, under canus-lupus 0.1.1), the call itself is read where it is written: `self_signed_hybrid::<ml_dsa::MlDsa44>` names a type that is the asset by itself (`regress/verify-72`). And where a macro writes the instantiation with a metavariable (`hybrid_keys::<$P>`), the type is in the invocation that hands the macro its tokens (`$callback!(::ml_dsa::MlDsa44, ..)` in lupine-cli 0.1.1's `dispatch!`), or in the one that hands that invocation its own: each is read outwards while it is written with a metavariable, and every type of the knowledge base it names is to be of the asset, since one that names two does not say which the code is given (`regress/verify-71`).

**Two crates of one name.** A path the context gives (`from `rcgen::KeyPair::generate_for``) is looked for in the text of the package its first segment names, and two packages of the build may have a library of that name. The verifier took the first, and read one version's function in the other's text: nine positions of raddy-http 0.8.0 rejected, twenty-two facts of apple-codesign 0.29.0 not shown. It now takes the package the occurrence's tag says (`[crate rcgen: rcgen 0.14.10]`: 5.7); for a path the file's own code writes, the one its package depends on; and where neither says, it reads the function in each: one that gives the value where another does not is a witness the text does not tell from the other, a fact not shown (`regress/analysis-203`).

**What it does not check.** Some claims come from the walk, the value search or the knowledge base, which a reader of the text cannot redo, and the verifier does not check them: the reachability tier (`reachable`, `present`) and the artifact tags; the provenance class of key material and the findings drawn from it; which of the functions an asset lists a call performs (a use is checked to be a function, not which one); a set's labels (member kind, `possible`, `one of N`, `selector`) beyond the witnesses above; the reason an unknown gives; an asset's registry name, except a boundary model's; the crate segment of the enclosing item's path. Nor does it ask the text what the compiler resolved at a step of an instantiation chain: that the code there calls the function instantiated, with the instance's type arguments. Nor can it see an operation the CBOM leaves out: it checks what is cited, not what is missing. The independent review measured this with one-change mutations of real CBOMs: every change to a position, a symbol, a descriptor, a witness, an `instantiated by` detail or a manifest entry was rejected, and the changes listed here were accepted.

**Running on packages never seen.** The fixtures and the labelled projects are what the tool was developed on; a package it has never been run on asks four questions that need no labels. Does the run complete (`cargo cbom --check-walk -o cbom.json` in the package as published)? Does `cargo cbom verify cbom.json --self-test` confirm every position and reject every shifted one? Does the walk check report no gap? Does the boundary check leave no call out? A no to any of them is a defect of the tool, never a property of the package: the first run over fifteen such packages (README, Unseen packages) found the verifier's misreadings listed above, the walk check's false gaps (5.6), the standard library's hash table missing from the boundary check (6.10) and the search's unbounded values (6.3); the two batches after it, fifty-two packages, found more source shapes the verifier misread, functions the linker joins by symbol and trait objects of `async` closure types missing from the walk (5.2), and three defects in how assets are assembled (6). A batch passes when every package of it does on its first run, and the batches go on until one does: a package that was run once is development material, and says nothing more about code never seen. Each finding becomes a fixture, and the earlier packages are re-run whole after the fixes, with their versions pinned: the re-run after the third batch caught two regressions the fixtures had not (pgp's hashers boxed by `Box::<T>::default()`, a shifted position accepted in biscuit-auth). The fourth and fifth batches, fifty-seven packages, found almost only the verifier's misreadings, and the re-run after the fifth found a rule added for it accepting eight shifted positions in jj-cli: the verifier's search rules were then replaced by the compiler's record (above), and the batches after that say whether a package never seen still finds a shape. The re-run of the earlier packages on the record found what the fixtures had not, each a fact about the record and none a shape of source to search for: items of a module declared inside a macro's invocation and written in its own file (5.7), a rewrite whose syntax a procedural macro writes, an occurrence two macro-made functions share; and shifting the record's own spans in the self-test found two the verifier did not hold (a closure's, an outermost invocation's), which now carry fingerprints. The sixth batch, the first on the record, did not pass either: of thirty-four packages that build here, seven failed, on what the text was still asked (which type a coerced expression has, the name a macro's path ends in, which hash a generic function's own code runs), on what the record left out (another crate's free function a macro writes, a chain that starts at a second owner), on a constant the driver could not read and on a walk check whose build a package's own optimisation level outlived. So the cases are no longer left to the packages to find: one fixture (`regress/verify-55`) is built by construction, the same file of cases compiled in the program, in a crate it depends on and a second time in the program, crossing who writes the code (a `macro_rules!` of another crate, an attribute, a derive, a function-like procedural macro, one of these writing another's invocation), what it writes (a free function, a method, an impl, a closure, an `async fn`, a static, a boxed trait object), where the item's name comes from and how the call is written. Run on the build the sixth batch ran on, the verifier rejected 61 of its 125 positions: four of the batch's seven findings, one of the re-run's, and one no package had shown yet (a static a macro's invocation names); a new kind of code is added there as a case first. The seventh batch, forty packages chosen for the most part among the dependents of the post-quantum crates the knowledge base had just gained (ml-dsa, slh-dsa, x-wing, fips203 to fips205, pqcrypto-mlkem: on code never seen the CBOMs named ML-DSA in ten packages, ML-KEM in nine, SLH-DSA in six, X-Wing in three), did not pass either: twenty-seven of the thirty-five that build here. Its seven findings are in what the verifier still reads from the text and not from the record: how an invocation names its macro when the name is a metavariable's (`$callback!(..)`, the macro handed over by name), which instantiation of a chain chooses the hash of a function of two type parameters, what a trait object's trait is called where it is imported under another name, where a pointer's variable is bound when it is named like the function it holds, which crate a qualified path's function is of (`<Vec<u8> as aead::Buffer>::extend_from_slice`), that a binary is a crate under its target's name; and one in the analysis, which cited two calls of one invocation together and left the second's record to be checked against the first's function. Each is a case of the fixture now, which the build the batch ran on fails (20 of 183 positions rejected, 2 shifted ones accepted). What these seven have in common is that none is in the record: every check that still derives a fact from the text (the type of a receiver, the binding of a variable, the choice of an instantiation) is one a package never seen can defeat, and is to move to the record or to be dropped. What such a run cannot show is a wrong algorithm name: that takes labels. The tenth batch added a kind of finding the position checks do not show, what a run costs. Its thirtieth package stopped the sweep for lack of memory, and the memory was the driver's (a generated file of one line, every site carrying the line: bounded now, `regress/driver-53`); running the fixtures under a memory limit afterwards showed the analysis of a seven-line program at 3.5 GB (the origin trees of a compression function written out round by round: bounded for one body together) and 165 MB of facts in every build with hybrid-array (the types of a trait implemented for every size, listed under each generic function: such a trait bounds nothing to a set). A part of the facts that grows with something else than the code is a defect like a wrong position, and the end-to-end check now fails on the facts of one crate over 128 MB. The batch's fourth package finding was a panic the driver caught: in arcis-compiler 0.16.0 a constant has a parameter's type in the body the item wrote (`F::ZERO`), the instance's arguments evaluate it, and reading the value by the type `F` panicked in the compiler's conversion; six items were not analysed. A value is read by its type in terms of the instance, and not at all where that has no layout (`regress/driver-54`). The eleventh and twelfth batches found both kinds again. Of positions: a shifted one accepted where a detail gave a position without its text (`regress/verify-57`), and correct ones rejected by a rule about instantiations that did not tell the instances of a caller apart (`verify-58`) and by two readings of what macros write, a call a derive puts at a documentation comment and a macro another macro's invocation defines (`verify-59`, `verify-60`). Of cost: a crate of 957,000 lines and a generated function of 30,712 blocks, each past the memory of the machine (`driver-56`), 2 GB of facts held twice by the analysis, and twelve minutes spent adding one dependency's records to a list by searching it.

What the verifier cannot check is listed at the top of `verify/mod.rs`. Where it reads a value from the text and reads another than the one claimed, it says mismatch, and it can be wrong there: two examples are writes made by code it does not read, and a store at a constant index read back at a variable index. A fixture may list known false mismatches in a `verify-known` file, and each one is checked by hand.

---

## 9. The Advisories

`cargo cbom --advisories <dir>` adds Layer 4: the vulnerabilities known of the build's packages, each with a verdict on whether the program's code reaches them. `<dir>` is a clone of the RustSec database; without a value it is the copy `cargo audit` keeps. Nothing is fetched, and the CBOM says which commit was read (`rcbom:run:advisories`).

### 9.1 From an advisory to a question

An advisory is a TOML header (the package, the versions that are fixed or were never affected) and a text. About one in five also names the functions at fault, `"cookie::PrivateJar::add" = [">= 0.14.0, < 0.18.3"]`. The `rustsec` crate reads them and says which versions each is of. `rcbom-vuln` matches them against the packages of `Cargo.lock` that come from crates.io. A fork or a local copy of the same name and version is other code: a note names it, and no verdict is given.

The other four in five leave no question to ask but whether any code of the package is reached, and for a package that is used the answer is yes. For eight of them, on curve25519-dalek, rsa, rustls and rustls-webpki, the text or the fix says where the fault is, and the knowledge base names it (`[[advisory]]`): the functions, as an advisory would write them; the versions whose published source was read, any other being left as it was; and why these. An entry is used only where the advisory names no function itself, and the CBOM says where the names came from (`rcbom:advisory:functions-from`). Two marks cover code that not every build has. `optional` is for code every one of the versions has and not every build compiles, a backend or a feature: a name that is not found is then a build without it, not an unresolved path. `nightly` is for versions that compile the code for a nightly compiler alone. The analysis runs one and the program's own build may not, so such code, when reached, leaves the advisory in triage.

For each package that is in the build, the driver is asked about the package as a whole and about each function named for that version. The questions travel in one variable, `RCBOM_ADVISORIES`, a line each: the library's crate name, the package's directory, the path. Only the crates that are walked read it, and the driver tells the compiler so. A new database has those crates checked again and leaves the rest of the build cache alone, which is why the variable is not part of what the facts are stamped with (5.7).

### 9.2 What a path names

An advisory writes a path as a user of the crate would. `cookie::PrivateJar::add` is defined in `cookie::secure::private`; `aes_gcm::AeadInPlace::decrypt_in_place_detached` is a method of a trait of another crate, `aead`, that aes-gcm implements. A comparison of texts would find neither among the functions reached, and would call both unreached. So `driver/advisories.rs` looks each path up as the compiler does, segment by segment from the crate's root, through re-exports and type aliases, private items included. What it finds may be:
- a function: every instance of it;
- a method of a type: the type's own, one of a trait it implements, the trait's default body run for that type, or a blanket implementation that may hold for it (`sha2::Sha256::digest`). A default body is one function for all the types that use it, so it counts only when it runs for the type named, or for a type that is not known;
- a method of a trait: every implementation the package writes, and the default body if the trait is the package's own;
- a type or a trait: all its methods. A module: all its functions.

A path that leads to nothing is `Unresolved`. The advisory may name something the version built no longer has, or have a name wrong, and neither says that the code at fault is not there.

### 9.3 The answer, and what leaves it open

The walk's instances are what is reached, those inside the algorithm crates included: there the walk records no operation (4.1), but it goes through them for the usage tier, and most advisories on cryptography point there. A function found among them is `Reached`, with the calls from it back to the entry point. Each instance and each static keeps how the walk first came to it, always from one it had come to before, so the way back ends. It goes through statics: the closure of a `LazyLock` is run by whoever uses the static, so the way goes from the closure to the static whose value holds it, and from there to the code that names the static. Some code of a dependency has no caller at all: a constructor in `.init_array`, the functions of a `#[global_allocator]`. There the way ends at an item the linker keeps by its attribute. The error that `main` returns is printed by the standard library, for `main`.

A library's generic functions have no instance, so a second pass (`library.rs`) reads their code by definition. What it finds is in two sets. *Reached* is what runs whatever the users choose: a function called or named, one that a constant or a static used there holds, the `Drop` of a value made there, and what a public constant holds, which users can call. *Possible* is what only a choice leads to: a trait's method called on a type parameter or through a trait object, for each type the code read names; a method the standard library may call on a value handed to it; the methods of what the public interface gives users; and all that those lead to in turn.

`NotReached` is the answer that must not be wrong, since it becomes `not_affected`. The walk not having met a function is not enough. Each of these is looked for first, and makes the answer `Open`, with the reason:
- the walk met its size limit, or an item it could not read;
- a trait object the program makes holds the function, and no call of the object's is seen: the function is in the binary;
- the compiler ran it for a constant (`const TABLE: u32 = table(4);`): the function is not in the artifact, and its result is. For the static of another crate the compiler keeps no code to read, so the driver names the crates with such statics. Where one of them depends on the package, and the function is one the compiler can run (`const fn`), the answer is open;
- a macro of the package wrote code that runs, for a question on the package as a whole;
- in a library: the function is among the possible ones, or the package's own items are in the public interface.

The second pass used to follow only the calls and the closures of generic code. The first run on real packages showed calls that started in a dependency's static with nothing before them, and looking for the reason showed the worse case: a function behind a `LazyLock`, a constant or a `Drop` that only generic code uses was `not_affected`. `regress/advisory-05` and `advisory-06` hold each way there is, with a function nothing runs beside it. The same two gaps were in the walk itself: a lazy static that only a library's generic code uses was `present`, not `reachable`, and so was a function in a thread's variable with a `const` value, in a program too (`regress/analysis-205`).

### 9.4 The verdict

`rcbom-vuln` joins the answers of all the artifacts. One that reaches a function is enough for `exploitable`; `not_affected` needs all of them to exclude it.

| what is known | state | justification |
|---|---|---|
| a function named is reached | `exploitable` | |
| the package is in `Cargo.lock` only | `not_affected` | `code_not_present` |
| the advisory is for another processor or system | `not_affected` | `requires_environment` |
| no crate of the package is in an artifact | `not_affected` | `code_not_present` |
| no function named is reached, or none of the package's code | `not_affected` | `code_not_reachable` |
| anything else | `in_triage` | |

"Anything else" always says what: neither the advisory nor the knowledge base names a function and the package's code is reached; a path is unresolved or open; only build scripts and procedural macros use the package, whose code runs when the program is built and may write or compile what is in it (`openssl-src`); the package brings native code and the advisory names no Rust function.

An advisory about the package rather than its code (`unmaintained`, `notice`) is a property of the library's component. An `unsound` one is treated as a vulnerability. A withdrawn one is left out.

### 9.5 In the document, and its check

Each match is an entry of CycloneDX's `vulnerabilities`, with the state, the reason in words, the library it affects, the answer for each function (`rcbom:advisory:function`) and the crypto assets it bears on (`rcbom:advisory:asset`): those the package provides, those its code uses, and those whose use is one of the calls that lead to the function. The calls are in `rcbom:advisory:reached-by`, written as the steps of an instantiation chain are (chapter 8). The calls inside the standard library are left out: a function given to `Iterator::map` is reached from the program's call of `collect`, which names what runs it.

`cargo cbom verify` holds each step to the source as it does a chain's: the span reads as recorded, on the line recorded, in the function the next step calls, and the last is in the program's own code. Three kinds of step are no call: `static`, where the code names the static; `held`, at the static's or constant's own name; and `kept`, which can only be the last, of an item of a dependency with an attribute that has the linker keep it, there or in the macro that writes it. It also holds the state to the answers beside it: `exploitable` has a function reached and the calls that lead there, `not_affected` has none reached and none open. `--self-test` shifts these positions too. What it cannot check is that a function is *not* reached, which is a statement about the whole program. For a binary, the walk check (5.6) is the evidence for that: what the linker keeps and the walk did not reach is a gap.

---

## 10. The Purposes

Each occurrence says whether it is there for security (Layer 3). The label is `security`, `non-security` or `undetermined`, with what it rests on. The rule is what a replacement would break: were the operation one that is not cryptographic, a CRC for a hash or a plain generator for a random one, would anything the program relies on for security be weaker?

### 10.1 What says it by itself

An algorithm made to protect is `security` whatever is done with its result: the primitives the knowledge base lists (`[purpose] protects`: encryption, signatures, MACs, key derivation, key agreement), key material, and any operation that encrypts, signs, verifies or makes a key, though its algorithm is unknown. That is a reading of what the algorithm is, not of what the program does with it: HKDF used to make a public label is `security` too.

A hash and a random number do not say it. SHA-256 makes a key, the name of a cache file or the tag of a tree of files, and the call looks the same. For these the tool follows the result.

### 10.2 Following a result

`driver/results.rs` takes each call that hashes or draws (`[results] of`) and follows what it gives forwards, through the instances the walk reached: into the functions it is handed to, back to the call it came in by, into what is written through a reference, along what is computed from it. A place is a local and the fields read of it, so a digest in one field of a struct is not in the field beside it.

The standard library is not entered. A call of it hands the value on to all it can write: its result, what its other arguments refer to, the closures it runs. Its types are taken for what they hold (`Some(x)` is `x`, a lock is what it guards), but for the two sides of a `Result`: what a function returns is not in the error it returns instead.

What a function of the standard library can do with a value is limited by its signature. `Result::<T, E>::ok` returns no `E` and asks nothing of one, so an error that has a file's name in it ends there. `and_then` cannot write into the `E` it is given either, though an `E` may be a trait object that refers to anything. An `E` that has to be `Debug` may be printed, into a panic's message or a text the call returns. Without this, the name in the error of a file that cannot be read came out again in the parser of what was read from it.

A crypto package is read or not by one rule, whoever calls it. The crates that are an algorithm, or its traits, are not entered: a call of one is a use, and the boundary check (6.10) has it. Any other crypto package (`age`, `hpke`, `rustls`, one the knowledge base does not know) is entered like the program's own code: its functions, closures, `Drop` and trait implementations. A call into it from another crate is a use as well. A call within it is not, as the boundary check has none of those either. Before this held for closures and `Drop`, a digest that such a package used as a key when a value was dropped could be called `non-security` (`regress/purpose-08`).

What is written to a file or a socket does not come back as the value, and the search ends there (`[results] ends`). A path is the exception: `canonicalize` and `read_dir` give the name back, so it is followed on.

A log is a use by itself too, and is not entered (`[results] named`): what `log::Log::log` or tracing's `Event::dispatch` is given is written to the log, whatever logger the program installs behind the trait object. tracing hands its fields over as `&dyn Value`; that trait's one function is on the same list, so a value made such an object is not taken for lost (`[results] objects`).

What comes out is a list of uses, each with its position, and what was not followed, in words: a pointer to a function, a trait object, a static, code that is not Rust's, too long a search.

The search stops at 20,000 values, which one `format!("{nonce:?}")` can fill, through the formatting of an error, in code that has nothing to do with the nonce. So the values that are certainly the result (10.3) are followed first, nearest first, and those that only may be after them. A limit then costs the claim that every use is known, and not a use for security a few lines further down.

### 10.3 Two questions, two standards of proof

`non-security` says that *every* use is harmless, so no use may be missed. The search therefore takes more than what happens: all that a call can write may hold the value.

`security` says that *one* use is there for security, so that use must be real, and a search that takes too much finds some that are not. A digest kept in a set beside a key, behind one lock, seemed to reach the key as soon as one call lost track of the field.

So each value also says whether it is certainly there. A step keeps the certainty only where:
- the fields stay known: a type of the program's that a call makes of the value holds it in some field, and which is not known;
- the call gives back the content, not something that depends on it: a length, an index, the element a digest was used to rank;
- the value was written before it is read, and not written over in between, on some path through the function;
- it is not a ciphertext of the value.

A use that is reached by any other step reads `may be given to AES-256-GCM as its key`. It keeps the label from being `non-security`, and never makes it `security`.

### 10.4 What a use means

| use | reading |
|---|---|
| the key, nonce, salt or password of an operation that protects, or its own state | `security` |
| signed or authenticated, for a digest, or the associated data of an encryption | `security`: it stands for what was hashed |
| compared in constant time (`[[sink]]`) | `security` |
| given to HKDF or its like | `security` where what is derived is certainly used as above |
| what a map or a set finds an element by; a digest that names a file; a digest in the log; how long a thread sleeps | harmless |
| encrypted; for a random number, signed or authenticated too | open: any content is |
| a random number in the log | open: it may be one that must not be told |
| compared, branched on, printed, written, sent, returned to a library's users | open |

One certain use for security makes the label `security`. It is `non-security` where there is a use, every one is harmless, and nothing was left unfollowed. None of them has to be certain: the search takes more than what happens, so what does happen is among them. All else is `undetermined`, with the open uses or the reasons.

A digest of a secret is never `non-security`: a session's token may be looked up by its digest. The secrets known are those the CBOM's own operations make, a number drawn, a key derived, a text decrypted. One read from a file or typed by a user is not known.

### 10.5 In the document, and its check

An occurrence's `additionalContext` has `purpose: <label>`, then `used: <what> at <where>` for each use and `because <reason>`. The asset has the property `rcbom:purpose`: `security` where one occurrence is, `non-security` where all are not.

`cargo cbom verify` holds each use to the source like any other position (chapter 8), and `--self-test` shifts it. It asks that an operation named by a use be one the CBOM has at that place, and that the label follow from the uses given: none that may be under `security`, none that is open under `non-security`. That a use was missed it cannot see.

---

## 11. The Policies

`cargo cbom check` (Layer 5, `crates/rcbom-policy`) reads a CBOM and a policy and says at what level each use is. It needs neither the sources nor the build.

### 11.1 The policy

The format is that of the custom policies of FBK's CBOMkit fork. A policy has *compliance levels*, what is said of one use ("Deprecated"), each of which has an *assessment level*, what it means for the whole ("to migrate"). A higher number is worse. A rule names an asset type, any number of conditions, and the level.

The rule with the most conditions decides: "RSA under 2048 bits" over "RSA". Of two with as many, the worse one does. `from` and `until` say when a rule is one and do not count. A use no rule is about gets the policy's default, and the report says that no rule is about it.

A policy that asks for what no CBOM can say (`purpose = "secure"`, a misspelled condition) is refused. Such a rule would never hold, and nobody would notice.

### 11.2 What is not known

A CBOM leaves things open: the size of an RSA key read from a file, where a nonce comes from, the purpose of a digest. So a condition holds, does not hold, or *may* hold.

The rules are gone through from the most specific down. One that does not hold is skipped. One that may hold gives a level that is possible, and the search goes on. The first that holds ends it. If all the levels found are the same the use is *decided*. If not it is *open*, with each level it may be and what is missing.

An example, with the shipped policy in 2031 and SHA-1 used for something undetermined:

| rule | holds? | level |
|---|---|---|
| SHA-1, purpose `non-security` | may | not public-key cryptography |
| SHA-1 | yes | disallowed |

The verdict is "Disallowed or Not public-key cryptography, as it is not known whether it is there for security". Taking the unknown for a no would have given "Disallowed", and in a policy written the other way round "allowed".

What a caller gives (`key: parameter`) may come from anywhere, so a rule about hard-coded keys may hold for it. `computed` is an answer: a function made it.

### 11.3 What is judged

Each occurrence is judged by itself, since two uses of SHA-1 may differ in purpose. Three kinds are apart:
- a `[component]`, the SHA-256 of an HMAC-SHA-256, is judged as the HMAC;
- a use that is only possible (a `type-join` member) is listed, and does not decide the level of the whole;
- nor does one the program does not reach.

The assessment of the whole is the worst among the rest. It is given twice where it differs: by what is decided, and at worst.

### 11.4 The comparison of two CBOMs

`cargo cbom diff OLD NEW` takes two uses for the same one where the same function makes the same call of the same algorithm for the same end. The line is not compared, so code that moved is no change. A use is *changed* where something else is said of it: its purpose, its reachability, where its key comes from. With `--policy`, only what is new or changed is judged.

### 11.5 The migration report

`cargo cbom migrate` asks another question than a policy does. A policy says how bad a use is; the report says what to do about it, and who can. It takes the uses the program reaches of algorithms that a quantum computer breaks, puts them in groups by package, and gives each group one step:

| step | when |
|---|---|
| change the program's own code | the program itself calls the algorithm |
| configure a dependency | the version in the build offers a post-quantum algorithm, and it is not on |
| update a dependency | a later version offers one |
| for a person to look at | a post-quantum algorithm is there too, and the CBOM does not say whether it protects the same thing |
| depends on others | nothing is known that the dependency offers, or somebody else has to act first (the authorities that issue certificates) |
| nothing to do now | a post-quantum algorithm is agreed on wherever the other side has one, or protects the same thing already (11.6) |

What a dependency offers is not in the CBOM. It is in the knowledge base (`[[offer]]`): since which version, by which feature, in which part of the package never, and what to do. Each entry names the source it was read from and the versions it holds for.

`nothing to do now` is the answer that must not be wrong, so it asks for the most. rustls shows why. A build with the provider of aws-lc-rs has the hybrid group X25519MLKEM768 since 0.23.22, and the CBOM shows that ML-KEM is reached. That does not mean it is used. A client starts with the first group of its list. Without the feature `prefer-post-quantum` the hybrid group is the last, so the connection is made with X25519, even with a server that would rather have the other; this was tried with both sides at 0.23.46. The feature is a default one since 0.23.27, and `default-features = false`, which many programs write, leaves it out. So the CBOM lists the features such a package is built with (`rcbom:features`), and without this one the step is `configure`. Of a CBOM that does not list them the step is `for a person to look at`.

The provider of ring has no post-quantum group in any version read, and its functions stay apart (`apart`), even in a build that has both providers.

The report ends with what it cannot say: the uses whose algorithm the CBOM does not name, each of which may be one more to migrate, and how many uses are in code the program does not reach.

### 11.6 Half of a hybrid

A program that moves to post-quantum cryptography seldom drops the old key exchange. It adds a KEM beside it and derives the key from both secrets, so that an attacker has to break both. The X25519 in such a hybrid can stay, and a report that lists it as work to do would be wrong. A program that merely has both, one for each version of its protocol, still has the work to do. The calls look the same. What differs is where the secrets go.

Two questions are asked, each answered on its safe side (`driver/results/hybrid.rs`):

- *Where may the secret of the exchange go?* The search of 10.2 is run again for it. A hash or a key derivation that certainly takes a KEM's secret too ends the way there. One that does not is no use yet, and what it makes is followed on. This search takes more than what happens, so nothing it does not find is a use.
- *What does a call certainly take?* The secret of each KEM is followed forwards through a function, block by block. A place has it only where it has it on every way to there, and whole. Half of an array, one element, what a function that is not listed gives back are not it, and a place that is written again no longer has it. This search takes less than what happens, so what it finds is so.

The label comes from both:

| label | when |
|---|---|
| `yes` | every way the secret goes ends in a hash, a MAC or a key derivation that takes a post-quantum KEM's secret too |
| `in part` | it does so somewhere, and certainly goes elsewhere too |
| `undetermined` | it does so somewhere, and may go elsewhere, or something was not followed |

Where the two are not found to meet, nothing is said.

The second search can miss a KEM's secret. So where a hash took the exchange's secret and no KEM's was found with it, what comes of that hash is never *certainly* a use by itself: it is `may be given to ..`, and the label is `undetermined`.

Some calls into a crypto package are no use of the secret: they give its bytes, compare it with zero, wipe it. The boundary check (6.10) has a reason for each call it excuses, and the knowledge base lists the reasons that are harmless here (`[hybrid] idle`). A generator that takes the secret as its seed is excused as an operation by that check, and is a use all the same. A call the check does not have at that place is listed as a use too.

What it does not see: secrets joined in a loop over slices, combined by arithmetic, or handed on through a trait object; and a KEM's secret that went through a derivation of its own first, since what a derivation makes may be meant to be sent. It does not ask what else is done with the KEM's secret: a program that prints it has a hybrid by this rule, and no protection from its KEM.

In the document an occurrence of the exchange has `hybrid: <label>`, then `mixed: with <KEM>, given to <operation> at <where>`, `also: <what> at <where>` and `not followed: <why>`. `cargo cbom verify` holds each place to the source and asks that the operation be one the CBOM has there, that the KEM be one it gives a security category, and that the label follow from what is listed.

---

## Appendix A: Where Things Are

| path | content |
|---|---|
| `crates/cargo-cbom` | the CLI (`main.rs`), schema validation (`validate.rs`), the walk check against the linker (`walkcheck.rs`), the vendored CycloneDX schemas (`schema/`), the verifier (`verify/`: `files.rs`, `lex.rs`, `source.rs`, `reads.rs`, `stores.rs`, `types.rs`, `members.rs`, `check.rs`, `macros.rs`, `manifest.rs`, `purpose.rs`, and `witness.rs`, the checks of the compiler's record) |
| `crates/rcbom-manifest` | Layer 1 |
| `crates/rcbom-driver` | the nightly driver: `main.rs` (the wrapper), `cx.rs` (its context), `names.rs` (paths and names), `scan.rs` (sites, and the boundary check's calls), `origins/` (argument origins, pointers and holders), `links.rs` (values across functions), `walk.rs` (reachability, and the calls the standard library makes for walked code), `statics.rs` (named data), `results.rs` (Layer 3: where a result goes) and `results/hybrid.rs` (secrets used together), `pta.rs`, `pta_solve.rs`, `pta_unify.rs` (the points-to engine) |
| `crates/rcbom-facts` | the facts format shared by driver and analysis |
| `crates/rcbom-kb` | the knowledge base loader; `data/seed.toml` (entries) and the CycloneDX Cryptography Registry |
| `crates/rcbom-analysis` | `run.rs` (the run), `sites.rs` (a site's occurrences), `search.rs` (the value search), `links.rs` (values across functions), `boundary.rs` (boundary models), `pointers.rs` (pointer and trait-object calls), `engine.rs` (the engine's answers), `unknowns.rs`, `coverage.rs` (the boundary check), `matcher.rs` (knowledge-base matching), `provenance.rs`, `purpose.rs` (Layer 3: what the uses mean), `hybrid.rs` (which key exchanges are half of a hybrid), `assets.rs`, `witness.rs` (the compiler's record, as the details give it), `cbom.rs` (CycloneDX assembly) |
| `crates/rcbom-vuln` | Layer 4 (chapter 9); the driver's part is `advisories.rs` |
| `crates/rcbom-policy` | Layer 5 (chapter 11): `policy.rs` (the file), `facts.rs` (what a CBOM says, and the conditions), `lib.rs` (the verdict), `diff.rs`, `report.rs` (Markdown, JSON, SARIF), `migrate.rs` (the migration report) |
| `policies/` | the policies shipped |
| `xtask/` | checks, e2e, scorers, summaries |
| `tests/fixtures/` | test programs, goldens, labels |
| `results/` | committed outputs behind the reported numbers |

Building and running:

```
rustup toolchain install nightly-2026-09-25 \
    --component rustc-dev,llvm-tools,rust-src,clippy,rustfmt
(cd crates/rcbom-driver && cargo build)      # the driver, on the pinned nightly
cargo build                                   # the CLI and libraries, on stable
cd <project> && <repo>/target/debug/cargo-cbom cbom -o cbom.json
<repo>/target/debug/cargo-cbom cbom verify cbom.json --self-test
RCBOM_PTA=1 RCBOM_BUILD_STD=1 <repo>/target/debug/cargo-cbom cbom -o cbom.json   # with the engine
```

## Appendix B: Environment Variables

Passed by the CLI to the driver:

| variable | meaning |
|---|---|
| `RCBOM_OUT` | where to write the facts |
| `RCBOM_KB_CRATES` | crates the knowledge base covers, and unmodelled crypto packages: sites naming their items are recorded |
| `RCBOM_STOP_CRATES` | algorithm and trait crates: no sites recorded inside them |
| `RCBOM_IMPL_CRATES` | the stop crates' own dependencies (their implementation) |
| `RCBOM_DUP_CRATES` | the packages whose library's name another package of the build shares, but those the knowledge base may name; a line each: the name, the package's identity, its directory. Each crate of such a name is written with its package's identity (5.7) |
| `RCBOM_LOCAL_DIRS` | the workspace's own packages: never stop crates |
| `RCBOM_SEMANTICS` | what the knowledge base's `[semantics]` says the driver needs: the random fills that write a whole buffer, how generators' type names end |
| `RCBOM_SYSROOT` | the pinned toolchain's sysroot |
| `RCBOM_ADVISORIES` | what the walks are asked of the advisories, a line each: the library's crate name, the package's directory, the function's path, empty for the package as a whole (chapter 9) |

Set by you:

| variable | meaning |
|---|---|
| `RCBOM_DRIVER` | the driver binary, when `--driver` is not given |
| `RCBOM_MAX_INSTANCES` | the walk's size limit (default 2,000,000) |
| `RCBOM_PTA=1` | run the points-to engine (chapter 7); `RCBOM_PTA_*` variables tune and trace it |
| `RCBOM_BUILD_STD=1` | build the standard library from source (for the engine) |
| `RCBOM_DEBUG`, `RCBOM_DEBUG_WALK` | print caught panics; print the walk's edges out of matching instances |
| `RCBOM_DEBUG_BARE` | print each crate name the facts hold without its identity, where two packages share it, with the string and its key (5.7) |
| `RCBOM_DEBUG_CELLS`, `RCBOM_DEBUG_LINKS` | print the driver's cell writes; print the analysis's link lookups |
| `RCBOM_DEBUG_FLOW`, `RCBOM_CHECK_FLOW` | print how many definitions each body of 64 blocks or more has; search for every answer read off a body's dominators as well and compare the two (the driver's own check, bodies of up to 4,096 blocks) |

Read by `cargo xtask e2e`:

| variable | meaning |
|---|---|
| `RCBOM_RESULTS` | where to write the fixtures' outputs (default: a fresh temporary directory; `results/fixtures` is the committed copy) |
| `RCBOM_E2E_CACHE` | a directory for the fixtures' build caches, kept between runs |
| `RCBOM_JOBS` | how many fixtures run in parallel (default: one per core, as far as memory allows) |
| `RCBOM_BLESS=1` | rewrite the golden files from this run |

## Appendix C: Implementation Choices at a Glance

| decision | in one line |
|---|---|
| analyse MIR via a `cargo check` wrapper | resolved calls, types and spans, with the real build (2.2) |
| nightly driver, stable everything else | the compiler API is unstable; the rest stays testable (2.2) |
| match by defining path | imports and re-exports name the same item (4) |
| stop at algorithm crates | the call into the library is the fact; its internals are noise (4.1) |
| a write is exact only when its target is proven | unknown shapes give unknowns, not drops (5.3) |
| defer trait-object methods until callable | sound and far less over-reached (5.5) |
| tag occurrences with their artifacts | one package, several binaries, different crypto (1.2, 5.5) |
| every `Origin` case followed or a gap | no closed-world defaults (6.3) |
| the engine only removes doubt | flow-insensitive extras would be misclassifications (7.2) |
| an independent text-based verifier with a self-test | a shared bug cannot confirm itself (8) |
| check the walk against the linker | every linked-not-walked gap is a missing edge (5.6) |
| the engine as an oracle in engine runs | its disagreements with the default run are reviewed, never let through (7.3) |
| account for every call into a crypto package | a call no occurrence cites and no stated reason excuses is cited by the check itself: nothing reached is dropped (6.10) |
| fix by code point, not by case | the next program needs only a neighbouring case (6.3) |

