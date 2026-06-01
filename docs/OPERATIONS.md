# OPERATIONS — Revocable TEE-Sealed NFT (v2 / revision 3)

Operational runbook. Fully built out in Step 8 / revision 3 (federated deployment).
This skeleton records the operational surface so the requirements have a home.

## TEE backend deployment

- **tee-hsm (pinned default for key custody):** provision the decryption capability
  into the cloud KMS / attested enclave; the key is generated inside, marked
  non-exportable, and never leaves. Provisioning requires a verified enclave-measurement
  attestation and (revision 3) a k-of-N operator authorisation.
- **cvm-sev-snp / cvm-tdx (bulk content):** deploy the confidential VM; wire the
  SEV-SNP attestation report / Intel DCAP quote verification. Bulk content uses the
  two-enclave split (custody enclave → co-attested CVM, key passed enclave-to-enclave).
- **enclave-sgx (small content / key custody):** deploy the enclave; wire DCAP quote
  verification.

Live backends that need real hardware/KMS are exercised by `#[ignore]` tests naming
the exact backend/quote; offline fixtures run in CI.

## Attestation service wiring

Each backend's attestation root and expected enclave measurement are configured and
recorded so a third party can independently verify which code was attested. Quotes are
nonce-bound and time-bounded; replayed or expired quotes are refused.

## Staleness-bound config

The fail-closed freshness staleness bound is validated config (per token policy). A
cached "eligible" older than the bound is not honoured; an unreachable chain denies.

## Federated operation (revision 3)

N ≥ 3 independent operator parties, each running its own node/service and its own
tee-hsm custody backend. Authority operations (mint/transfer/revoke/provision/release)
route through a k-of-N threshold. Readiness checks chain reachability, tee-hsm
reachability, and threshold-quorum reachability, and fails closed below quorum. The
federation tolerates up to N − k parties down; below quorum it fails cleanly.

### EP commissioning, multi-tenancy, and observability (revision 3)

- **EP commissioning (REQ-CLD-V2-002):** operator parties coordinate the v1 EP
  commissioning model — distinct parties run distinct modules; a data-owner party may
  commission an operator to write data-storage transactions WITHOUT divulging the
  second (obfuscation) seed, so the operator writes but cannot de-obfuscate (v1
  REQ-OVL-050/051/054). This is the patent's native multi-party mechanism.
- **Per-tenant audit isolation (REQ-TEN-V2-002):** each tenant's audit log is
  tamper-evident (v1 cmp append-only) and isolated; no tenant's audit data is readable
  by another.
- **Per-tenant quotas (REQ-TEN-V2-003, REQ-SEC-V2-043):** per-tenant rate limits,
  quotas, and resource bounds are enforced (v1 API limits) so one tenant cannot
  exhaust another's resources.
- **Observability readiness (REQ-CLD-V2-011):** per-party and aggregate metrics and
  tracing; readiness checks chain, tee-hsm, and quorum reachability and fails closed
  when quorum is unreachable. No secret appears in any metric, trace, or log.
