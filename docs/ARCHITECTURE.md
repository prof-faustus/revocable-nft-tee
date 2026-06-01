# ARCHITECTURE — Revocable TEE-Sealed NFT (v2 / revision 3)

## v1 dependency (REQ-DEP-V2-001)

v2 is a **separate** repository that **consumes the v1 foundation unmodified** and
never forks, copies, or re-implements it.

- **v1 foundation:** `overlay-broadcast` — the BSV-native Rust implementation of
  EP 4 046 048 B1 (overlay-network multi-function key mapping) and GB 2623780 B
  (blockchain-enabled broadcast encryption).
- **Pinned revision:** `374b1b16d3c342d7a6860c2163cb17f28eb64c25` (short `374b1b1`).
  Recorded here as the exact v1 rev this build consumes; v1 is referenced by path
  (`../overlay-broadcast/crates/*`) in `Cargo.toml`.
- **Consumed crates (unmodified):** `bsv`, `cipher`, `ckd`, `keygraph`, `overlay`,
  `broadcast`, `session`, `custody`, `kst`, `secmem`, `obs`.
  - `cipher` is aliased on import as `v1_cipher` because the name collides with the
    transitive RustCrypto `cipher` crate; the `package = "cipher"` key selects v1's
    crate unambiguously.

v2 adds NO parallel revocation mechanism: forward revocation is effected through v1's
GB broadcast + session mechanics; the TEE enforces v1's revocation, it does not
replace it (REQ-DEP-V2-002).

## v2 crates (build order, Section 9)

| Crate | Role | Status |
|---|---|---|
| `xtask` | gate runner (banned-tokens, overclaim, fn-size, rtm, sbom) | Step 1 ✅ |
| `token` | NFT issuance / ownership / transfer / burn over BSV | Step 2 ✅ |
| `tee` | Tee trait + backends (sev-snp, tdx, sgx, tee-hsm) + attestation | Step 3 ✅ |
| `rnft` | integration: token + v1 broadcast/session + tee; 5 flows + revocation + freshness | Steps 4/6 ✅ |
| `cli` | v2 reference driver (`rnft-cli`): full mint/access/revoke/burn lifecycle | Step 8 ✅ |
| `cloud` | multi-party federation, k-of-N threshold, multi-tenant (revision 3) | v3 |

## Reproduce & selftest (REQ-BLD-V2-001 step 9)

The build is deterministic: pinned toolchain (1.96.0), pinned v1 rev (`374b1b1`), and a
committed `Cargo.lock`; the SBOM regenerates from it (`cargo run -p xtask -- sbom`).
The reference lifecycle (`cargo run -p cli -- demo`) is the end-to-end selftest — it
runs mint → access(granted) → revoke → access(denied) → burn over the genuine v1
block-181 SPV fixture and the offline reference TEE, with no live infrastructure. Live
BSV-node and live-TEE-hardware paths are `#[ignore]` tests naming the exact backend.

v2 crates MAY depend on v1 crates; v1 SHALL NOT depend on v2 — no dependency cycles
(REQ-GOV-V2-002).

## TEE backends and default (REQ-TEE-V2-001)

The `Tee` trait abstracts sealed decryption. Concrete backends, all behind the trait
and selectable by validated config:

- `cvm-sev-snp` — AMD SEV-SNP confidential VM (bulk content decryption).
- `cvm-tdx` — Intel TDX confidential VM (bulk content decryption).
- `enclave-sgx` — Intel SGX enclave (small-content / key custody).
- `tee-hsm` — TEE-backed HSM / cloud confidential-compute KMS (key custody + short
  content; highest key-custody assurance).

**Default (revision 3, pinned):** `tee-hsm` for key custody and `cvm-sev-snp` for bulk
content. Bulk media uses the documented two-enclave split: the tee-hsm custody enclave
unwraps the per-asset content key and releases it **only** into a co-attested
confidential-compute boundary under mutual attestation; the key is never released to
the holder. Each backend's attestation mechanism and per-backend residual risk are
detailed in Step 3 / `docs/SECURITY.md`.

## Revocation binding and fail-closed freshness

Detailed in Step 4. Forward revocation spends/withholds the holder's v1 session member
output and rekeys the v1 GB graph (publicly provable on-chain); `decrypt_gated` gates
every decryption on a fresh SPV-verified eligibility check inside the TEE that fails
closed when the chain is unreachable.
