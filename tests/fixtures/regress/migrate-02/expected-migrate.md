# Migration to post-quantum cryptography

| to do | secrecy | signatures |
|---|---|---|
| For a person to look at | 5 | 0 |
| Nothing to do now | 1 | 0 |

Counted are the entries below: one for each package and thing to do. What is encrypted, or agreed on, with an algorithm of the first column can be recorded today and read once there is a quantum computer; a signature has to hold on the day it is checked.

Post-quantum algorithms the program reaches: ML-KEM-768.

## Key establishment and encryption: first

### For a person to look at

A post-quantum algorithm is there too, and the CBOM does not say whether it already protects the same thing.

- **x25519**. Its secret is used together with that of ML-KEM-768, and elsewhere too: given to AES-256-GCM at src/main.rs:232:9-232:25 as `encrypt_in_place`.
  - at `src/main.rs:228` (keyderive)
- **x25519**. Its secret is used together with that of ML-KEM-768, and elsewhere too: given to ChaCha12-RNG at src/main.rs:258:64-258:72 as `next_u64`, and 1 more.
  - at `src/main.rs:256` (keyderive)
- **x25519**. Its secret is used together with that of ML-KEM-768, and elsewhere too: given to `std::fs::write` at src/main.rs:245:4-245:18 as `std::fs::write`.
  - at `src/main.rs:243` (keyderive)
- **x25519**. Its secret is used together with that of ML-KEM-768, and elsewhere too: may be given to HMAC-SHA-256 at src/main.rs:284:29-284:39 as `into_bytes`, and 1 more.
  - at `src/main.rs:268` (keyderive)
- **x25519**. The program's own code reaches ML-KEM-768 too, and the two are not seen to be combined: where they are, this one is half of a hybrid and can stay.
  - at `src/main.rs:127` (keyderive), `src/main.rs:134` (keyderive), `src/main.rs:145` (keyderive), `src/main.rs:162` (keyderive), `src/main.rs:177` (keyderive) and 6 more

### Nothing to do now

A post-quantum algorithm protects the same thing already, or does wherever the other side has one.

- **x25519**. It is half of a hybrid and can stay: its secret is only used together with that of ML-KEM-768.
  - at `src/main.rs:101` (keyderive), `src/main.rs:114` (keyderive), `src/main.rs:33` (keyderive), `src/main.rs:47` (keyderive), `src/main.rs:54` (keyderive) and 2 more

