# OPEN ITEMS — known limitations to close on real infrastructure

Everything in this repository builds and tests green offline, and the BSV on-chain
paths were exercised against a **real self-hosted BSV node** (see
`evidence/live-regtest.md`). The items below are the ones that still require external
hardware/services this build environment does not have. They are tracked here, openly,
rather than hidden behind passing tests.

## 1. TEE hardware backends (OPEN) — the only genuine external dependency

**Status: open.** Requires real confidential-compute hardware + the vendor SDKs, which
are not present on the build machine (WSL2 provides a Linux node, not an attested
confidential VM).

What is built and tested today:

- The full **backend-agnostic** logic is real and tested: attestation-quote
  verification (fail-closed, fresh, measurement-pinned), key-never-leaves, gated
  output, fail-closed SPV freshness, seal/unseal, and the two-enclave bulk handoff.
- A clearly-labelled **software reference backend** (`SoftwareTee`) exercises that
  logic offline. It is **NOT a hardware security boundary** (documented in
  `docs/SECURITY.md` and the `tee` crate docs).
- The four hardware backends (`cvm-sev-snp`, `cvm-tdx`, `enclave-sgx`, `tee-hsm`) are
  selectable behind the `Tee` trait; the vendor-SDK FFI is isolated in the single
  audited `syscall` module and, with no SDK linked, fails closed with
  `BackendUnavailable`.

What remains to validate on real hardware (the `#[ignore]` tests, each naming its
exact prerequisite):

| Test | Needs |
|---|---|
| `tst_tee_v2_001_live_sev_snp` | a live AMD SEV-SNP confidential VM + its SEV-SNP attestation report |
| `tst_tee_v2_001_live_tdx` | a live Intel TDX confidential VM + an Intel DCAP quote |
| `tst_tee_v2_001_live_sgx` | a live Intel SGX enclave + an Intel DCAP quote |
| `tst_teeh_v2_001_live_tee_hsm` | a live cloud KMS/HSM attested enclave (`TEE_HSM_ENDPOINT`) |
| `tst_cld_v2_010_live_federated_deploy` | N operator parties, each with its own cloud KMS/HSM, mutually attested |

**To close:** point the build at an actual confidential VM (a cloud SEV-SNP/TDX
instance) or a real cloud KMS endpoint. The live backend then wires against the
vendor's real attestation (DCAP / SEV-SNP report / KMS attestation) exactly where the
verified `verify_quote` logic already plugs in, and the `#[ignore]` tests become real
attested runs — the same way the BSV node `#[ignore]`s were turned into the live
broadcast + SPV run in `evidence/live-regtest.md`.

## 2. Live BSV node broadcast / SPV (DONE on regtest; OPEN for public testnet/mainnet)

Performed live on a self-hosted regtest node (broadcast + confirm + SPV by the build's
own code — `evidence/live-regtest.md`). The corresponding `#[ignore]` tests stay
`#[ignore]` only because the offline gate has no node; the real captured node data is
re-verified offline in `crates/cli/tests/live_spv_test.rs`.

**To close for a public network:** run the same `ops/node/` scripts against a funded
public BSV testnet/mainnet endpoint (ARC broadcaster + a header/merkle-proof source).
No code change is required — only the endpoint and funded UTXOs.
