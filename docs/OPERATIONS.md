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
