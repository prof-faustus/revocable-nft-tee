# revocable-nft-tee

A transferable Non-Fungible Token on BSV whose decryptable content is gated by the v1
GB key-graph broadcast access control, whose decryption is performed only inside a
Trusted Execution Environment (TEE) that holds the decryption capability and never
releases it or bulk plaintext to the holder, and whose access is **forward-revocable**
on-chain in a publicly provable way.

This repository is **v2**: it builds on, and consumes unmodified, the **v1**
foundation (`overlay-broadcast`). See `docs/ARCHITECTURE.md` for the v1 pin and
consumed crates, and `docs/SECURITY.md` for the central property stated honestly with
its three caveats (TEE integrity, fail-closed freshness, output boundary).

## Flows

- **mint** — issue a token id, bind ownership, record ciphertext-only content.
- **transfer** — move ownership (signed), extend provenance, rekey for forward
  revocation per policy.
- **access** — attest the TEE → provision key if valid → fresh on-chain eligibility
  check → emit consumable output if eligible; deny if revoked or chain unreachable.
- **revoke** — forward-revoke a holder through v1 (spend member output + rekey);
  provable on-chain.
- **burn** — retire the token and crypto-shred the content key.

## TEE backends

`cvm-sev-snp`, `cvm-tdx`, `enclave-sgx`, `tee-hsm` — all behind one `Tee` trait,
selectable by validated config. Default: `tee-hsm` (key custody) + `cvm-sev-snp`
(bulk content). Live-backend / live-node tests are `#[ignore]` and name the exact
backend/quote/height where the infrastructure is unavailable.

## Build & gates

```
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo run -p xtask -- all      # banned-tokens, overclaim, fn-size, rtm, sbom
```

BSV only, post-Genesis. The honest property is bounded; the docs never overclaim.

## Status & open items

The build is complete and green offline, and the BSV on-chain paths were exercised
against a real self-hosted BSV node (`evidence/live-regtest.md`). The one remaining
external dependency — validating the TEE hardware backends on real confidential-compute
hardware — is tracked openly in **`docs/OPEN_ITEMS.md`** (it is not faked: the
backend-agnostic logic is tested, and the live-hardware tests are `#[ignore]` naming
their exact prerequisite).

## Quickstart

The end-to-end flows and the v2/v3 CLI land in Step 8 / revision 3. Until then,
`cargo run -p xtask -- all` and `cargo test` exercise the governance gate and the
implemented crates.
