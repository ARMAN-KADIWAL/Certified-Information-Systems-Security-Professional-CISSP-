# Lab 1 — Understanding Security Concepts

Practical study of confidentiality, integrity, availability and non-repudiation. This is a source-based educational implementation; the missing Task 4.1 ending is independently reconstructed, not recovered from the original course.

| Task | Script |
|---|---|
| 1 — AES-based confidentiality | [aes_encryption.py](aes_encryption.py) |
| 2 — SHA-256 integrity | [integrity_check.py](integrity_check.py) |
| 3 — RSA-PSS signatures | [digital_signatures.py](digital_signatures.py) |
| 4 — Combined demonstration | [comprehensive_security.py](comprehensive_security.py) |

## Run

Use the provided Linux lab environment with Python and cryptography already available. On a separate approved development environment, the requirements file records the locally tested version. Run in a fresh dedicated directory containing these scripts:

```bash
umask 077
python3 aes_encryption.py
python3 integrity_check.py
python3 digital_signatures.py
python3 comprehensive_security.py
python3 -m unittest -v test_security
```

## Validation

All four corrected scripts ran successfully in an isolated Linux environment with cryptography 46.0.4; selected assertions confirmed file round-trip, restrictive AES key permissions, SHA-256 tampering detection, valid/invalid RSA signatures and verified same-session backup recovery. The additional unittest suite is provided for repeatable checks. The original Al Nafi cloud environment has not been independently verified.

## Corrections and limitations

- The supplied combined script ended after a bare return in its verification exception handler. Added persistence, retrieval, backup recovery, audit log and entry point.
- Reuse one timestamp for signing and verification.
- Fernet provides authenticated AES-128-CBC encryption with HMAC-SHA256, not raw AES or AES-256.
- Generated secret keys are not printed or committed. Private key files use restrictive Linux permissions; the unencrypted demo RSA private key is not appropriate for production.
- The SHA-256 baseline must itself be trusted. The standalone signature demonstration uses one demo key for all claimed authors; this does not prove separate real identities.
- The combined demo keeps keys in memory; its local backup is recoverable in the same session only. Metadata is not confidential, and the access-level field is a label, not enforced authorization. Self-reported timestamps and in-memory logs are not trusted timestamping or tamper-proof audit trails.
- Use only synthetic files in a dedicated directory. Never publish actual private keys, generated documents, confidential data or full restricted course handouts.
