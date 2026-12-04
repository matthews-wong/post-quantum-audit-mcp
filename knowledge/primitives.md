# Cryptographic primitives and migration decisions

| Evidence | Role and action |
| --- | --- |
| SSLv2/3, TLS 1.0/1.1 | Legacy protocol debt. Remove obsolete negotiation today. Prefer TLS 1.3, evaluate any TLS 1.2 exception by policy and client inventory, and measure the negotiated group. |
| TLS 1.3 on its own | A protocol version. A session using classical X25519 or P-256 still has classical key establishment, including with AES-256-GCM. A TLS 1.3 cipher suite names AEAD and hash, while the group controls key agreement. |
| RSA encryption/transport, DH, ECDH and X25519 | Quantum-vulnerable key establishment. Prioritize paths carrying data with a long secrecy lifetime. Use a protocol-supported hybrid with ML-KEM where interoperable and approved. |
| RSA signatures, ECDSA, Ed25519, DSA | Quantum-vulnerable authentication. Inventory leaf and issuer keys, issued credentials and verifiers, token consumers, firmware and release signing. Test a supported ML-DSA or SLH-DSA profile where available. |
| AES, ChaCha20-Poly1305, SHA-2, SHA-3 and HMAC | Review strength, construction, key size, and use. Known generic quantum speedups have a different effect from Shor's algorithm on RSA and ECC. NIST IR 8547 treats approved symmetric primitives offering at least 128 bits of classical security as meeting at least its category 1 requirements. Use AES-256 where the relevant policy or security margin calls for it. |
| MD5/SHA-1, DES/3DES, RC4 | Investigate weak legacy cryptography independently of PQC. Distinguish signatures and attacker-controlled collision contexts from checksums. Migrate security-sensitive use to approved modern constructions. |
| Password hashing | Review salted Argon2id or the applicable policy-approved password KDF. A raw SHA-256 digest of a password is a password storage concern. Rehash on login or use a planned reset flow. |
| JWT / JOSE | Inventory the actual signer and verifier allowlists. RS/ES and EdDSA indicate classical public-key signatures, while HS uses shared secrets and changes the trust model. RFC 9964 defines ML-DSA for JOSE and COSE. Before rollout, check issuer, verifier, JWKS, token size, and rollover behavior. |
| KMS envelope encryption | Inspect both the data AEAD and the key-encryption or key-establishment mechanism. Track historical ciphertext and key version needs. Confirm whether rewrapping is enough or re-encryption is required for the specific storage format. |

Hybrid key establishment protects recorded encrypted sessions against harvest now, decrypt later when supported and actually negotiated. For signatures, consider live impersonation plus long-lived artifacts that will still be trusted after migration. A KEM derives a shared secret. A signature authenticates. Use maintained protocol implementations with standardized combiners, authenticated encryption, and implementation guidance.

[NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) · [RFC 8996](https://www.rfc-editor.org/info/rfc8996) · [RFC 10024](https://www.rfc-editor.org/info/rfc10024) · [NIST KEM guidance](https://csrc.nist.gov/pubs/sp/800/227/final) · [JWT guidance](https://www.rfc-editor.org/info/rfc8725) · [Argon2](https://www.rfc-editor.org/info/rfc9106)

[RFC 9964 for JOSE and COSE](https://datatracker.ietf.org/doc/html/rfc9964) · [RFC 9881 for X.509](https://datatracker.ietf.org/doc/html/rfc9881)
