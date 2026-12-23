# Migration to post-quantum cryptography

| to do | secrecy | signatures |
|---|---|---|
| Change the program's own code | 0 | 1 |
| Configure a dependency | 1 | 0 |
| Depends on others | 0 | 2 |

Counted are the entries below: one for each package and thing to do. What is encrypted, or agreed on, with an algorithm of the first column can be recorded today and read once there is a quantum computer; a signature has to hold on the day it is checked.

## Key establishment and encryption: first

### Configure a dependency

The version in the build offers a post-quantum algorithm that is not in use.

- **rustls 0.23.45**: ECDH-P-256, ECDH-P-384, x25519. Use rustls's provider of aws-lc-rs (its feature `aws_lc_rs`, and no `ring`), which offers X25519MLKEM768 by default; the provider of ring has no post-quantum group.
  - in the build by `advisory-03 -> rustls`
  - at `rustls-0.23.45/src/crypto/ring/kx.rs:45` (keygen), `rustls-0.23.45/src/crypto/ring/mod.rs:195` (keyderive), `rustls-0.23.45/src/crypto/ring/kx.rs:106`, `rustls-0.23.45/src/crypto/ring/kx.rs:83`, `rustls-0.23.45/src/crypto/ring/kx.rs:98` and 3 more
  - from rustls 0.23.22 to 0.23.46, src/crypto/aws_lc_rs/mod.rs (`DEFAULT_KX_GROUPS`), src/crypto/ring/mod.rs and src/manual/defaults.rs; the order was tried with both sides at 0.23.46

## Signatures: next

### Change the program's own code

The program itself calls the algorithm.

- **RSA-PKCS1-1.5-SHA-256**. ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) takes its place; keys and signatures are larger.
  - at `src/bin/verifies.rs:12` (verify)

### Depends on others

The program's authors cannot do it alone: they can ask the dependency's, or replace it.

- **rustls 0.23.45**: ECDSA-P-256-SHA-256, ECDSA-P-256-SHA-384, ECDSA-P-384-SHA-256, ECDSA-P-384-SHA-384, Ed25519, RSA-PKCS1-1.5-SHA-256, RSA-PKCS1-1.5-SHA-384, RSA-PKCS1-1.5-SHA-512, RSA-PSS-SHA-256, RSA-PSS-SHA-384, RSA-PSS-SHA-512. The signatures are those of the peers' certificates, and change when their authorities issue post-quantum ones.
  - in the build by `advisory-03 -> rustls`
  - at `rustls-0.23.45/src/crypto/ring/sign.rs:182` (sign), `rustls-0.23.45/src/crypto/ring/sign.rs:330` (sign), `rustls-0.23.45/src/crypto/ring/sign.rs:418` (sign), `rustls-0.23.45/src/crypto/ring/mod.rs:109`, `rustls-0.23.45/src/crypto/ring/mod.rs:110` and 36 more
  - from rustls 0.23.46, src/crypto/aws_lc_rs/mod.rs (`SUPPORTED_SIG_ALGS`)
- **rustls-webpki 0.103.15**: ECDSA-P-256-SHA-256, ECDSA-P-256-SHA-384, ECDSA-P-384-SHA-256, ECDSA-P-384-SHA-384, Ed25519, RSA-PKCS1-1.5-SHA-256, RSA-PKCS1-1.5-SHA-384, RSA-PKCS1-1.5-SHA-512, RSA-PSS-SHA-256, RSA-PSS-SHA-384, RSA-PSS-SHA-512. The signatures are those of the peers' certificates, and change when their authorities issue post-quantum ones.
  - in the build by `advisory-03 -> rustls-webpki`
  - at `rustls-webpki-0.103.15/src/ring_algs.rs:42` (verify), `rustls-webpki-0.103.15/src/ring_algs.rs:117`, `rustls-webpki-0.103.15/src/ring_algs.rs:138`, `rustls-webpki-0.103.15/src/ring_algs.rs:159`, `rustls-webpki-0.103.15/src/ring_algs.rs:179` and 11 more
  - from rustls-webpki 0.103.13, src/aws_lc_rs_algs.rs and src/ring_algs.rs

## Not known

4 uses the program reaches are of an algorithm the CBOM does not name, or does not say this of. Each may be one more to migrate.

16 uses are in code the program does not reach, and are not listed.
