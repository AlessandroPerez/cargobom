# Migration to post-quantum cryptography

| to do | secrecy | signatures |
|---|---|---|
| For a person to look at | 3 | 0 |
| Nothing to do now | 1 | 0 |

Counted are the entries below: one for each package and thing to do. What is encrypted, or agreed on, with an algorithm of the first column can be recorded today and read once there is a quantum computer; a signature has to hold on the day it is checked.

Post-quantum algorithms the program reaches: ML-KEM-768.

## Key establishment and encryption: first

### For a person to look at

A post-quantum algorithm is there too, and the CBOM does not say whether it already protects the same thing.

- **mixer 0.1.0**: x25519. Its secret is used together with that of ML-KEM-768, and elsewhere too: may be given to `std::fs::write` at mixer-0.1.0/src/lib.rs:69:4-69:18 as `std::fs::write`.
  - in the build by `migrate-03 -> mixer`
  - at `mixer-0.1.0/src/lib.rs:67` (keyderive)
- **mixer 0.1.0**: x25519. Its secret is used together with that of ML-KEM-768, and elsewhere too: may be given to `std::fs::write` at src/main.rs:10:4-10:18 as `std::fs::write`.
  - in the build by `migrate-03 -> mixer`
  - at `mixer-0.1.0/src/lib.rs:60` (keyderive)
- **mixer 0.1.0**: x25519. The package's code also reaches ML-KEM-768, combined with this one or in its place perhaps.
  - in the build by `migrate-03 -> mixer`
  - at `mixer-0.1.0/src/lib.rs:24` (keygen), `mixer-0.1.0/src/lib.rs:77` (keyderive), `mixer-0.1.0/src/lib.rs:86` (keyderive), `mixer-0.1.0/src/lib.rs:18`

### Nothing to do now

A post-quantum algorithm protects the same thing already, or does wherever the other side has one.

- **mixer 0.1.0**: x25519. It is half of a hybrid and can stay: its secret is only used together with that of ML-KEM-768.
  - in the build by `migrate-03 -> mixer`
  - at `mixer-0.1.0/src/lib.rs:51` (keyderive)

## Not known

6 uses the program reaches are of an algorithm the CBOM does not name, or does not say this of. Each may be one more to migrate.

