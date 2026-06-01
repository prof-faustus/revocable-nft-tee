# COMPLIANCE — Revocable TEE-Sealed NFT (v2 / revision 3)

## No plaintext / personal data on-chain (REQ-TOK-V2-010, REQ-SEC-V2-007)

The NFT's decryptable content exists **only as ciphertext**, encrypted under the v1 GB
message-encryption-key of the token's key graph, stored on-chain (OP_FALSE OP_RETURN)
or by content-addressable reference whose ciphertext rehashes to the committed hash.
The write path refuses cleartext. No plaintext or personal data is written on-chain.

## Crypto-shred burn (REQ-TOK-V2-004)

Burn/retire spends the owner output to an unspendable/retire output, marks the token
retired in provenance, and crypto-shreds the content key (via v1 `kst`) so the content
becomes permanently undecryptable. There is no recovery path for a shredded key — this
is intentional and irreversible.

## Secret handling (REQ-SEC-V2-031)

All secret/key material is held in v1 `secmem` containers (`SecretBytes`): zeroized on
drop, redacted in `Debug`, never serialized or displayed, compared in constant time.
No secret appears in logs, metrics, traces, errors, or serialization across v2 crates.

## Requirement traceability

`docs/RTM.csv` maps every `REQ-*-V2` to its verification method and test id(s),
CI-gated with no orphan rows (REQ-GOV-V2-010). Acceptance is `REQ-BLD-V2-002` (v2) and
`REQ-BLD-V2-011` (revision 3): every flow works end to end, the key never leaves the
TEE, fail-closed freshness denies on offline/stale, forward revocation is publicly
provable, the collusion bound is documented and demonstrated, and no claim exceeds the
honest property.
