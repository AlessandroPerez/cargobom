# cargo-cbom: the tool and its five layers

## The tool

`cargo cbom` is a Cargo subcommand. It writes a CycloneDX 1.7 Cryptography Bill of Materials (CBOM) for a Rust workspace. The CBOM lists the crypto libraries the built program ships and the algorithms it uses with them, call site by call site. It also lists the key material handed to them and where that material comes from. Every finding cites a position in the source. `cargo cbom verify` re-reads every cited position and checks it against the source.

The rules every layer keeps:
- **The built artifact only.** The CBOM covers one target, one feature set and the `release` profile. Code a feature or `cfg` leaves out is a different artifact.
- **Never drop an operation.** An operation whose algorithm is not found is reported as `unknown`, with the reason. The boundary check makes this hold on every run: each call the reachable code makes into a crypto package is cited, excused by a reason the knowledge base states, or cited by the check itself as an unknown operation.
- **Honest sets.** Each algorithm reaching a call says how it is chosen, with a witness in the code: `fixed`, `table`, `caller`, `object`, `static`, `dyn`, `container` or `type-join`. The last four are marked *possible* where the member only may reach the call (`dyn` when more than one type is coerced to the object).
- **The knowledge base is data.** `crates/rcbom-kb/data/seed.toml` maps library APIs to Cryptography Registry names. The analysis has no library-specific code.

```
            Cargo workspace
                  │
  Layer 1  packages          cargo metadata, manifests, lockfile        built
  Layer 2  code              rustc driver (MIR) → facts → analysis      built
                  │
           CBOM (CycloneDX 1.7, schema-validated) → cargo cbom verify   built
                  │
  Layer 3  usage purpose     where each result goes, in the driver     built
  Layer 4  vulnerabilities   RustSec + reachability on the Layer 2 walk built
  Layer 5  policy            rules over the finished CBOM               built
```

Layers 1 and 2 decide *what is there*. Layers 3 to 5 add *what it means*: what each use is for, whether a known vulnerability is reachable, and whether a policy allows it. Each later layer reads what the earlier ones wrote. None needs a second compilation: Layer 4 puts its questions to the walk of Layer 2 before it runs.

### Where the tool stands among existing ones

For Rust, existing tools either infer algorithms from which library is present, or match text:

| tool | what it does for Rust |
|---|---|
| cdxgen + rusi | the only source-level path: crates classified by a fixed table, source matched without types |
| lens3329, smp-pqc-inventory | manifests and lockfiles only; algorithms inferred from the library's identity ("does not prove use") |
| acdi, cipherscope | regex (acdi), regex plus tree-sitter (cipherscope); no types, no data flow |
| CodeQL | Rust GA since October 2025; three crypto queries over a 35-line RustCrypto model; no CBOM |
| Semgrep | one Rust crypto rule (weak hash constructors) |
| sonar-cryptography (CBOMkit) | the reference generator for Java, Python and Go; its Rust rules were never merged |

What cargo-cbom adds is the algorithm *at the call site*, resolved through generics, trait objects, function pointers, constants and values passed across functions. Each answer comes with its label and witness, and every position is verified.

## Layer 1: packages (built)

- **What:** the crypto packages that ship in this build. For each: its role in the knowledge base (`algorithm`, `trait` or `protocol`), and the backend its features select (rustls with aws-lc-rs or ring). Also the native libraries the build links, and crypto packages the knowledge base does not model, recognised by their metadata, an explicit list or a name that is a registry algorithm's; a package the knowledge base has at a version it does not cover is marked so. With Layer 2, each package also gets a usage tier: declared but not used, present, or reachable (`--manifest-only` leaves it unknown).
- **How:** `cargo metadata` gives the resolved graph and features without compiling. The manifests and lockfile are read as text, for the position where each package enters the build. Packages are matched to knowledge-base records by package name and version range. `--manifest-only` stops here and compiles nothing.
- **Existing tools used:** `cargo metadata` through the `cargo_metadata` crate, and `toml_edit` for positions.
- **Comparable tools:** lens3329, smp-pqc-inventory and rusi's crate table cover about this layer alone. cargo-auditable's embedded dependency list would extend it to built binaries; it is not used yet.
- Details: `in-too-deep.md` 3.

## Layer 2: code (built)

- **What:** each crypto operation the program can reach. For each: the algorithms reaching it, with their label, and its parameters (lengths, iterations, modes). Also the algorithms computed inside it (the hash of an HMAC), the key material handed to it with its provenance (hard-coded, random, derived, parameter), its reachability, and, when the workspace builds several binaries, which of them use it.
- **How:**
  - A driver on a pinned nightly (`nightly-2026-09-25`) runs as `RUSTC_WRAPPER` under `cargo check`.
  - It reads MIR through `rustc_public`: the monomorphised instances it walks from each binary's entry points, and a library's generic functions, which no instance shows. `--check-walk` checks that walk against the linker: code a binary contains that the walk did not reach, outside the standard library and the modelled crates, is a missing edge.
  - It records sites and value links as facts (JSON).
  - A stable analysis matches the facts against the knowledge base. It follows values backwards across functions, and applies the boundary models (jsonwebtoken, TLS configuration).
  - The boundary check accounts for every call the walked code makes into a crypto package (also those the standard library makes for it): cited by an occurrence, excused by a reason the knowledge base states (`[[aside]]`: a view, a copy, an accessor), or cited by the check itself as an unknown operation.
  - The analysis assembles the CBOM and validates it against the vendored CycloneDX 1.7 schemas.
  - An opt-in points-to engine only removes doubt: it narrows or closes gaps and never adds algorithms. Where it finds a value a search claiming completeness missed, the call gets the unknown. Its disagreements with the default analysis are printed, which makes it a check on that analysis.
- **Existing tools used:**
  - the compiler's `rustc_public` and `rustc_middle`;
  - the CycloneDX 1.7 schema and its Cryptography Registry, which supplies the names;
  - the `jsonschema` crate.
- **Adapted, not linked:** the driver pattern of Kani and Charon.
- **Used only as an oracle:** Rupta (a MIR points-to analysis, GPL), run locally on probes and never vendored.
- **Rejected after spikes:** SVF and PhASAR on LLVM IR, which lose pointers in Rust IR and run out of memory on xh, and a SCIP-based verifier, which has no types.
- Details: `in-too-deep.md` 4–8.

## Layer 3: usage purpose (built)

- **What:** each occurrence is `security`, `non-security` or `undetermined`, with what the label rests on. It tells SHA-256 that names a cache file from the same call that makes a key. The test is what a replacement would break: with a CRC for the hash, or a plain generator for the random one, would anything the program relies on for security be weaker?
- **How:**
  - *By what it is:* encryption, signatures, MACs, key derivation and agreement, key material, and any operation that encrypts, signs or makes a key are `security`. The knowledge base lists them (`[purpose]`).
  - *By where the result goes:* for a hash or a random number, the driver follows the result forwards through the whole program, across calls and returns, and records each use with its position.
  - *Two standards of proof:* `security` needs one use the value certainly comes to; `non-security` needs every use to be known and harmless. A use that only may be one keeps the label open.
  - *What a use means* is in the knowledge base too: the key or nonce of an operation, a constant-time comparison, a map's key, a file's name, a line of the log, how long a thread sleeps (`[[role]]`, `[[sink]]`).
- **Undetermined:** what depends on more than the code says, such as a digest that is compared, printed, sent or returned to a library's users. The open uses are listed.
- **Output:** `purpose: <label>` with `used: ...` or `because ...` in the occurrence's context, and `rcbom:purpose` on the asset. `cargo cbom verify` checks each use's position, and that the label follows from the uses.
- **No model, by decision:** what the rules leave open stays `undetermined`; no language model guesses at it. A linear SVM was tried on 105 labelled uses of a hash or a random number, each package judged by what was learnt from the others: at best 82 right, where always answering `security` gives 78, and 7 uses for security called harmless. That is the costly mistake, so it is not in the tool.
- **Existing tools:** none classifies purpose at the call site.
  - The closest is package-level relevance by Hirsch et al.: a three-model local ensemble, F1 0.82–0.86, matching cloud models.
  - Crypistry's rule repository (Näther and Hirsch, 2026) and CodeQL's `rust/weak-sensitive-data-hashing` cover parts of the sink rules.
- **Left out by decision:** tests, build scripts, SipHash and the other hashers that are not cryptographic.

## Layer 4: vulnerabilities (built)

- **What:** with `--advisories`, the known advisories against the packages of the build, each linked to the library and to the crypto assets it bears on (those the package provides or uses, and those whose use leads to the code at fault). Each gets a VEX state saying whether the vulnerable code can run.
- **How:**
  1. Match a local copy of the RustSec database against `Cargo.lock`, the packages of crates.io only.
  2. Before the build, hand the driver the functions the advisories name (`affected.functions`, about 22% of the advisories), those the knowledge base names for eight crypto advisories that name none, or else the package itself.
  3. Each artifact's walk answers. The compiler resolves the names in the version built, because advisories write the path a user would, seldom the defining one.
  4. Set the state, in CycloneDX's words:
     - `exploitable` when a function named is reached, with the calls that lead there, each a position the verifier checks;
     - `not_affected` when nothing named is reached (`code_not_reachable`), when no code of the package is in an artifact or it is in the lockfile only (`code_not_present`), or when the advisory is for another platform (`requires_environment`);
     - `in_triage`, with the reason, for the rest: no function known and the package's code reached, a name the version does not have, a way to the function the walk does not decide, native code, code that runs at build time.
  5. An advisory about the package and not its code (`unmaintained`, `notice`) is a property of the library's component.
- **The state that must not be wrong is `not_affected`.** The walk over-approximates (trait objects reach every coerced type), so it errs towards `exploitable`. What it does not follow is looked for apart, and makes the state `in_triage`: a function the compiler ran for a constant or a static, one only an unused trait object holds, a macro's code, what a library's generic functions or public interface give its users.
- **Existing tools:**
  - The `rustsec` crate (behind cargo-audit) reads the advisories and decides which versions they are of.
  - OSV-Scanner's Rust call analysis answers the reachability question from the binary's debug information; Semgrep Supply Chain added Rust reachability in April 2026.
  - lens3329 correlates lockfiles with RustSec and OSV, without reachability.
  - What is new here: reachability comes from the same walk the CBOM's tiers come from, so the VEX and the CBOM agree, and each state carries its reason or its evidence.
- **Not done:** native libraries (aws-lc, OpenSSL) against OSV and NVD.
- **Output:** CycloneDX `vulnerabilities` with their analysis (VDR/VEX).
- Details: `in-too-deep.md` 9.

## Layer 5: policy (built)

- **What:** `cargo cbom check` says for each use at what level of a policy it is, by which rule. `cargo cbom diff` says what changed between two CBOMs, for a pull request, and with a policy judges only what is new.
- **How:**
  - The finished CBOM is all that is read, so a CBOM of another tool can be judged too.
  - A policy is a TOML file in the format of FBK's CBOMkit fork: assessment and compliance levels, and rules of which the one with the most conditions decides, or the worse of two alike.
  - Added to the format: whether a quantum computer breaks it, Layer 3's purpose, reachability, whether a key exchange is half of a hybrid, where a key or a nonce comes from, the VEX state, the days a rule is in force, several values for one condition, a `*` in a name.
  - A condition may also be *not known* to hold: the CBOM does not say the size of a key, or the purpose. The verdict is decided only if it is the same either way. Else it is open, with the levels it may be and what is missing: that is the analyst's part.
  - A use that only may be (`type-join`) and one the program does not reach are listed and do not decide the whole.
- **Policy shipped:** `policies/pqc-migration.toml`, from NIST IR 8547 (October 2026), each rule with its table or section. It puts key establishment and encryption first (what is recorded today can be read later), then signatures, and changes with the date: deprecated after 2030, disallowed after 2035.
- **Output:** Markdown, JSON, and SARIF 2.1.0 with the position of each use. The command fails where the CBOM is at the policy's worst level (`--fail-on`).
- **Migration:** `cargo cbom migrate` turns the same CBOM into a list of things to do, for each package and algorithm that a quantum computer breaks. Key establishment and encryption come first, then signatures.
  - *In the program's own code:* change it, unless it is half of a hybrid already. The driver follows the secret of each key exchange, and that of each KEM, to the hash or key derivation that takes both. Where the exchange's secret goes nowhere else, there is nothing to do. Where it does, or may, or where the two are not seen to meet, a person has to look, and is told where.
  - *In a dependency's code:* configure it, where the version in the build has a post-quantum algorithm that is off; update it, where a later one has; else ask its authors or replace it. What each offers is in the knowledge base (`[[offer]]`), from the source of the versions named there.
  - *Nothing to do now:* for a dependency, only where a post-quantum algorithm is reached in its own code and the two sides of a connection agree on it by themselves.
- **Existing tools:**
  - The FBK CBOMkit fork (Foroncelli et al., SSR 2025) is where the format is from. There a value the CBOM does not have makes the rule not match, so a milder rule may decide without a word.
  - cbomctl 0.1.4: seven national packs (BSI, ANSSI, ASD, the EU roadmap, EO 14412, NIST IR 8547 as a draft, CNSA 2.0) and where they contradict. It reads our CBOMs as they are, so nothing is wrapped. It answers for signatures and ML-KEM. X25519, ECDH and RSA-OAEP it leaves `INDET`: it takes `keyderive` for a key derivation whatever the primitive, and the family from the hash in the name. An unknown algorithm that encrypts it passes.
  - sbom-tools: CNSA 2.0 and NIST IR 8547 checks, with SARIF and OSCAL output (not tried).
  - acdi applies the NIST IR 8547 timeline to its own findings (not tried).
- Details: `in-too-deep.md` 11.

## What we have atm

Layers 1 and 2 and the verifier are built, and evaluated on:
- the frozen ground-truth suite (53 programs, 107 call sites);
- six real projects with labels;
- seven held-out crates.io crates, labelled blind before any run;
- the labelled rusi fixtures, against rusi;
- external reference cases by BOM Fidelity: the rusi fixture `cbom-real-crates-app` with five controlled variants, and jwt-cli 6.1.1 and hkdf 0.12.4 labelled blind; published as a citable reference package;
- four independent reviews of the whole project, each reproducing every number. The first labelled two more crates blind (the review set); each later one attacked the analysis with new programs and blind crates, and the fourth broke the boundary check in ways since fixed in the check.

The numbers are in the README's Results. Its Limitations lists what the CBOM covers, where it deliberately differs from a label written by the rules, and what it does not do yet. Layers 3 to 5 are built; how well they do on programs nobody tuned them for is not measured yet.
