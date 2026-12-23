# Migration to post-quantum cryptography

| to do | secrecy | signatures |
|---|---|---|
| Change the program's own code | 1 | 1 |
| Configure a dependency | 1 | 0 |
| Update a dependency | 1 | 0 |
| Depends on others | 0 | 2 |
| Nothing to do now | 1 | 0 |

Counted are the entries below: one for each package and thing to do. What is encrypted, or agreed on, with an algorithm of the first column can be recorded today and read once there is a quantum computer; a signature has to hold on the day it is checked.

Post-quantum algorithms the program reaches: ML-DSA-44, ML-DSA-65, ML-DSA-87, ML-KEM-768.

## Key establishment and encryption: first

### Change the program's own code

The program itself calls the algorithm.

- **RSA-OAEP-SHA-256, x25519**. ML-KEM (FIPS 203) takes its place, alone or beside it in a hybrid such as X-Wing. It is a KEM: one side sends a ciphertext, and keys and messages are larger.
  - at `src/main.rs:12` (encrypt), `src/main.rs:5` (keygen), `src/main.rs:6` (keyderive), `src/main.rs:11`, `src/main.rs:57` and 1 more

### Configure a dependency

The version in the build offers a post-quantum algorithm that is not in use.

- **rustls 0.23.46**: ECDH-P-256, ECDH-P-384, x25519. Use rustls's provider of aws-lc-rs (its feature `aws_lc_rs`, and no `ring`), which offers X25519MLKEM768 by default; the provider of ring has no post-quantum group.
  - in the build by `migrate-01 -> rustls`
  - at `rustls-0.23.46/src/crypto/ring/mod.rs:195` (keyderive), `rustls-0.23.46/src/crypto/ring/kx.rs:106`, `rustls-0.23.46/src/crypto/ring/kx.rs:83`, `rustls-0.23.46/src/crypto/ring/kx.rs:98`, `rustls-0.23.46/src/crypto/ring/mod.rs:177` and 2 more
  - from rustls 0.23.22 to 0.23.46, src/crypto/aws_lc_rs/mod.rs (`DEFAULT_KX_GROUPS`), src/crypto/ring/mod.rs and src/manual/defaults.rs; the order was tried with both sides at 0.23.46

### Update a dependency

A later version offers a post-quantum algorithm.

- **hpke 0.13.0**: x25519. From 0.14.0 on, name a post-quantum KEM where the program names hpke's (X-Wing in place of DHKEM(X25519), by the features `x25519` and `mlkem`, both on by default); both sides have to change.
  - in the build by `migrate-01 -> hpke`
  - at `hpke-0.13.0/src/dhkex/x25519.rs:139` (keyderive), `hpke-0.13.0/src/dhkex/x25519.rs:131`, `hpke-0.13.0/src/dhkex/x25519.rs:168`, `hpke-0.13.0/src/dhkex/x25519.rs:169`, `hpke-0.13.0/src/dhkex/x25519.rs:50` and 1 more
  - from hpke 0.14.0, README.md and the features of Cargo.toml

### Nothing to do now

A post-quantum algorithm protects the same thing already, or does wherever the other side has one.

- **rustls 0.23.46**: ECDH-P-256, ECDH-P-384, x25519. TLS 1.3 agrees on X25519MLKEM768 with a peer that has it, and on this only with one that does not.
  - in the build by `migrate-01 -> rustls`
  - at `rustls-0.23.46/src/crypto/aws_lc_rs/mod.rs:293` (keyderive), `rustls-0.23.46/src/crypto/ring/kx.rs:45` (keygen), `rustls-0.23.46/src/crypto/aws_lc_rs/mod.rs:256`, `rustls-0.23.46/src/crypto/aws_lc_rs/mod.rs:257`, `rustls-0.23.46/src/crypto/aws_lc_rs/mod.rs:258` and 6 more
  - from rustls 0.23.22 to 0.23.46, src/crypto/aws_lc_rs/mod.rs (`DEFAULT_KX_GROUPS`), src/crypto/ring/mod.rs and src/manual/defaults.rs; the order was tried with both sides at 0.23.46

## Signatures: next

### Change the program's own code

The program itself calls the algorithm.

- **Ed25519**. ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) takes its place; keys and signatures are larger.
  - at `src/main.rs:19` (keygen, sign)

### Depends on others

The program's authors cannot do it alone: they can ask the dependency's, or replace it.

- **rustls 0.23.46**: ECDSA-P-256-SHA-256, ECDSA-P-256-SHA-384, ECDSA-P-256-SHA-512, ECDSA-P-384-SHA-256, ECDSA-P-384-SHA-384, ECDSA-P-384-SHA-512, ECDSA-P-521-SHA-256, ECDSA-P-521-SHA-384, ECDSA-P-521-SHA-512, Ed25519, RSA-PKCS1-1.5-SHA-256, RSA-PKCS1-1.5-SHA-384, RSA-PKCS1-1.5-SHA-512, RSA-PSS-SHA-256, RSA-PSS-SHA-384, RSA-PSS-SHA-512. The signatures are those of the peers' certificates, and change when their authorities issue post-quantum ones.
  - in the build by `migrate-01 -> rustls`
  - at `rustls-0.23.46/src/crypto/aws_lc_rs/sign.rs:196` (sign), `rustls-0.23.46/src/crypto/aws_lc_rs/sign.rs:304` (sign), `rustls-0.23.46/src/crypto/aws_lc_rs/sign.rs:520` (sign), `rustls-0.23.46/src/crypto/ring/sign.rs:182` (sign), `rustls-0.23.46/src/crypto/ring/sign.rs:330` (sign) and 87 more
  - from rustls 0.23.46, src/crypto/aws_lc_rs/mod.rs (`SUPPORTED_SIG_ALGS`)
- **rustls-webpki 0.103.17**: ECDSA-P-256-SHA-256, ECDSA-P-256-SHA-384, ECDSA-P-256-SHA-512, ECDSA-P-384-SHA-256, ECDSA-P-384-SHA-384, ECDSA-P-384-SHA-512, ECDSA-P-521-SHA-256, ECDSA-P-521-SHA-384, ECDSA-P-521-SHA-512, Ed25519, RSA-PKCS1-1.5-SHA-256, RSA-PKCS1-1.5-SHA-384, RSA-PKCS1-1.5-SHA-512, RSA-PSS-SHA-256, RSA-PSS-SHA-384, RSA-PSS-SHA-512. The signatures are those of the peers' certificates, and change when their authorities issue post-quantum ones.
  - in the build by `migrate-01 -> rustls -> rustls-webpki`
  - at `rustls-webpki-0.103.17/src/aws_lc_rs_algs.rs:48` (verify), `rustls-webpki-0.103.17/src/ring_algs.rs:42` (verify), `rustls-webpki-0.103.17/src/aws_lc_rs_algs.rs:103`, `rustls-webpki-0.103.17/src/aws_lc_rs_algs.rs:110`, `rustls-webpki-0.103.17/src/aws_lc_rs_algs.rs:117` and 32 more
  - from rustls-webpki 0.103.13, src/aws_lc_rs_algs.rs and src/ring_algs.rs

## Not known

5 uses the program reaches are of an algorithm the CBOM does not name, or does not say this of. Each may be one more to migrate.

89 uses are in code the program does not reach, and are not listed.
