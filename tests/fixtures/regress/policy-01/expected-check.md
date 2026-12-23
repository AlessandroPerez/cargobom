# The rules of an organisation

Policy `organisation`, from made up for this test. Judged as of 2027-06-30.

**Assessment: not compliant.**

| level | uses | only possible | not reached |
|---|---|---|---|
| Forbidden | 8 | 0 | 0 |
| To replace | 5 | 0 | 1 |
| Allowed | 15 | 0 | 0 |
| open | 7 | 0 | 0 |

## Forbidden

Not to be used.

| asset | use | where | why |
|---|---|---|---|
| AES-256-GCM | encrypt | `src/main.rs:56` | A nonce that is a constant |
| HMAC-SHA-1 |  | `src/main.rs:40`, `src/main.rs:42` | SHA-1 in no new code |
| HMAC-SHA-1 | tag | `src/main.rs:41`, `src/main.rs:42` | SHA-1 in no new code |
| PBKDF2-SHA-1-1000-32 | keyderive | `src/main.rs:46` | SHA-1 in no new code |
| RSA-1024 | keygen | `src/main.rs:94` | An RSA key of less than 2048 bits |
| SHA-1 | digest | `src/main.rs:32` | SHA-1 in no new code |

## To replace

Allowed until it is replaced.

| asset | use | where | why |
|---|---|---|---|
| ML-KEM-768 | encapsulate | `src/main.rs:81` | A category below 5 |
| ML-KEM-768 | keygen | `src/main.rs:79` | A category below 5 |
| x25519 |  | `src/main.rs:75` | Key establishment that a quantum computer breaks |
| x25519 | keyderive | `src/main.rs:75` | Key establishment that a quantum computer breaks |
| x25519 | keygen | `src/main.rs:74` | Key establishment that a quantum computer breaks |
| SHA-1 | digest | `src/main.rs:102` | SHA-1 in code the program does not reach (not reached from the program's entry points) |

## Allowed

Nothing is said against it.

| asset | use | where | why |
|---|---|---|---|
| AES-128-GCM |  | `src/main.rs:67` | no rule of the policy is about it |
| AES-256-GCM |  | `src/main.rs:55`, `src/main.rs:60` | no rule of the policy is about it |
| AES-256-GCM | encrypt | `src/main.rs:63` | no rule of the policy is about it |
| ChaCha12-RNG | generate | `src/main.rs:68` | no rule of the policy is about it |
| HMAC-SHA-256 |  | `src/main.rs:33`, `src/main.rs:35` | no rule of the policy is about it |
| HMAC-SHA-256 | tag | `src/main.rs:34`, `src/main.rs:35` | no rule of the policy is about it |
| ML-KEM-1024 | encapsulate | `src/main.rs:82` | no rule of the policy is about it |
| ML-KEM-1024 | keygen | `src/main.rs:80` | no rule of the policy is about it |
| OS-RNG | generate | `src/main.rs:62`, `src/main.rs:109` | no rule of the policy is about it |
| SHA-1 | digest | `src/main.rs:20` | SHA-1 where nothing relies on it |
| SHA-224 | digest | `src/main.rs:50` | no rule of the policy is about it |

## For an analyst

The CBOM does not say all that the rules ask for, and the level depends on it.

| asset | use | where | may be | not known |
|---|---|---|---|---|
| AES-128-GCM | encrypt | `src/main.rs:69` | Forbidden or Allowed | where the nonce comes from |
| RSA | keygen | `src/main.rs:88` | Forbidden or Allowed | the size |
| RSA-OAEP-SHA-256 |  | `src/main.rs:90`, `src/main.rs:96` | Forbidden or To replace | the parameter set or key size |
| RSA-OAEP-SHA-256 | encrypt | `src/main.rs:90`, `src/main.rs:96` | Forbidden or To replace | the parameter set or key size |
| SHA-1 | digest | `src/main.rs:27` | Forbidden or Allowed | whether it is there for security |

11 occurrences are a part of another algorithm (the hash of an HMAC), and are judged as that algorithm.

1 of the policy's 9 rules are not in force on 2027-06-30.
