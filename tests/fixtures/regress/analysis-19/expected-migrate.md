# Migration to post-quantum cryptography

| to do | secrecy | signatures |
|---|---|---|
| Configure a dependency | 1 | 0 |
| Depends on others | 0 | 2 |

Counted are the entries below: one for each package and thing to do. What is encrypted, or agreed on, with an algorithm of the first column can be recorded today and read once there is a quantum computer; a signature has to hold on the day it is checked.

Post-quantum algorithms the program reaches: ML-DSA-44, ML-DSA-65, ML-DSA-87, ML-KEM-768.

## Key establishment and encryption: first

### Configure a dependency

The version in the build offers a post-quantum algorithm that is not in use.

- **rustls 0.23.45**: ECDH-P-256, ECDH-P-384, x25519. Turn on rustls's feature `prefer-post-quantum` (a default one since 0.23.27, which `default-features = false` leaves out). Without it X25519MLKEM768 is offered last, and a client starts with X25519 and stays with it, even where the server would rather have the other; a server follows the client's choice, and needs no change.
  - in the build by `a19 -> rustls`
  - at `rustls-0.23.45/src/crypto/aws_lc_rs/mod.rs:293` (keyderive), `rustls-0.23.45/src/crypto/ring/kx.rs:45` (keygen), `rustls-0.23.45/src/crypto/aws_lc_rs/mod.rs:257`, `rustls-0.23.45/src/crypto/aws_lc_rs/mod.rs:258`, `rustls-0.23.45/src/crypto/aws_lc_rs/mod.rs:259` and 6 more
  - from rustls 0.23.22 to 0.23.46, src/crypto/aws_lc_rs/mod.rs (`DEFAULT_KX_GROUPS`), src/crypto/ring/mod.rs and src/manual/defaults.rs; the order was tried with both sides at 0.23.46

## Signatures: next

### Depends on others

The program's authors cannot do it alone: they can ask the dependency's, or replace it.

- **rustls 0.23.45**: ECDSA-P-256-SHA-256, ECDSA-P-256-SHA-384, ECDSA-P-256-SHA-512, ECDSA-P-384-SHA-256, ECDSA-P-384-SHA-384, ECDSA-P-384-SHA-512, ECDSA-P-521-SHA-256, ECDSA-P-521-SHA-384, ECDSA-P-521-SHA-512, Ed25519, RSA-PKCS1-1.5-SHA-256, RSA-PKCS1-1.5-SHA-384, RSA-PKCS1-1.5-SHA-512, RSA-PSS-SHA-256, RSA-PSS-SHA-384, RSA-PSS-SHA-512. The signatures are those of the peers' certificates, and change when their authorities issue post-quantum ones.
  - in the build by `a19 -> rustls`
  - at `rustls-0.23.45/src/crypto/aws_lc_rs/sign.rs:196` (sign), `rustls-0.23.45/src/crypto/aws_lc_rs/sign.rs:304` (sign), `rustls-0.23.45/src/crypto/aws_lc_rs/sign.rs:520` (sign), `rustls-0.23.45/src/crypto/aws_lc_rs/mod.rs:161`, `rustls-0.23.45/src/crypto/aws_lc_rs/mod.rs:162` and 46 more
  - from rustls 0.23.46, src/crypto/aws_lc_rs/mod.rs (`SUPPORTED_SIG_ALGS`)
- **rustls-webpki 0.103.15**: ECDSA-P-256-SHA-256, ECDSA-P-256-SHA-384, ECDSA-P-256-SHA-512, ECDSA-P-384-SHA-256, ECDSA-P-384-SHA-384, ECDSA-P-384-SHA-512, ECDSA-P-521-SHA-256, ECDSA-P-521-SHA-384, ECDSA-P-521-SHA-512, Ed25519, RSA-PKCS1-1.5-SHA-256, RSA-PKCS1-1.5-SHA-384, RSA-PKCS1-1.5-SHA-512, RSA-PSS-SHA-256, RSA-PSS-SHA-384, RSA-PSS-SHA-512. The signatures are those of the peers' certificates, and change when their authorities issue post-quantum ones.
  - in the build by `a19 -> rustls -> rustls-webpki`
  - at `rustls-webpki-0.103.15/src/aws_lc_rs_algs.rs:48` (verify), `rustls-webpki-0.103.15/src/aws_lc_rs_algs.rs:103`, `rustls-webpki-0.103.15/src/aws_lc_rs_algs.rs:110`, `rustls-webpki-0.103.15/src/aws_lc_rs_algs.rs:117`, `rustls-webpki-0.103.15/src/aws_lc_rs_algs.rs:124` and 16 more
  - from rustls-webpki 0.103.13, src/aws_lc_rs_algs.rs and src/ring_algs.rs

## Not known

3 uses the program reaches are of an algorithm the CBOM does not name, or does not say this of. Each may be one more to migrate.

68 uses are in code the program does not reach, and are not listed.
