# Migration to post-quantum cryptography

Policy `pqc-migration`, from NIST IR 8547 (October 2026), https://doi.org/10.6028/NIST.IR.8547. Judged as of 2026-12-22.

**Assessment: to migrate.**

| level | uses | only possible | not reached |
|---|---|---|---|
| Disallowed | 0 | 0 | 0 |
| Deprecated | 0 | 0 | 0 |
| To migrate first | 0 | 0 | 0 |
| To migrate | 2 | 0 | 0 |
| Quantum-resistant | 0 | 0 | 0 |
| Not public-key cryptography | 38 | 0 | 0 |
| Not judged | 0 | 0 | 0 |
| open | 0 | 0 | 0 |

## To migrate

Deprecated after 2030 and disallowed after 2035 where it is quantum-vulnerable (Tables 2 and 4), disallowed in 2030 where it is symmetric with 112 bits of security (Sec. 4.1.3).

| asset | use | where | why |
|---|---|---|---|
| Ed25519 |  | `src/main.rs:198` | Quantum-vulnerable signature (Table 2): deprecated after 2030, disallowed after 2035 |
| Ed25519 | sign | `src/main.rs:81` | Quantum-vulnerable signature (Table 2): deprecated after 2030, disallowed after 2035 |

## Not public-key cryptography

Symmetric cryptography, hash functions and random numbers are not what a quantum computer breaks (Sec. 4.1.3); this policy says nothing else of them.

| asset | use | where | why |
|---|---|---|---|
| AES-256-GCM |  | `src/main.rs:156`, `src/main.rs:165` | Not public-key cryptography |
| AES-256-GCM | encrypt | `src/main.rs:166`, `src/main.rs:213` | Not public-key cryptography |
| ChaCha12-RNG | generate | `src/main.rs:41`, `src/main.rs:153`, `src/main.rs:155` and 6 more | Not public-key cryptography |
| HMAC-SHA-256 |  | `src/main.rs:72`, `src/main.rs:74`, `src/main.rs:145` | Not public-key cryptography |
| HMAC-SHA-256 | tag | `src/main.rs:73`, `src/main.rs:74`, `src/main.rs:139` | Not public-key cryptography |
| HMAC-SHA-256 | verify | `src/main.rs:147` | Not public-key cryptography |
| SHA-256 | digest | `src/main.rs:20`, `src/main.rs:27`, `src/main.rs:33` and 11 more | Not public-key cryptography |
| SHA-512 |  | `src/main.rs:64` | Not public-key cryptography |
| SHA-512 | digest | `src/main.rs:65`, `src/main.rs:67`, `src/main.rs:132` | Not public-key cryptography |

8 occurrences are a part of another algorithm (the hash of an HMAC), and are judged as that algorithm.

4 of the policy's 13 rules are not in force on 2026-12-22.
