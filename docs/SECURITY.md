# SECURITY — Revocable TEE-Sealed NFT (v2 / revision 3)

This document states the security property the system delivers **exactly**, with its
caveats, and the threat model. It does not flatter the design. Any claim beyond what
is written here is a build failure (enforced by the overclaim/terminology gate,
REQ-DOC-V2-003).

## The central property (stated honestly)

With decryption sealed inside an attested Trusted Execution Environment (TEE) and the
decryption key **never** released to the holder, access to the NFT's content is
**forward-revocable** on-chain in a publicly provable way: after revocation the TEE
refuses further decryption; the holder never obtains the key nor a durable
bulk-plaintext copy.

This holds **subject to three caveats**, each binding and documented, never hidden:

1. **TEE integrity (caveat i).** The guarantee rests on the integrity of the chosen
   TEE. A microarchitectural **side-channel** (the SGX class — Foreshadow,
   Plundervolt, SGAxe, ÆPIC — and the SEV-SNP / TDX equivalents), a physical attack,
   or a broken attestation root can permit key extraction and defeat revocation. This
   residual risk is real. The system does **not** claim revocation holds against a
   compromised TEE.

2. **Fail-closed freshness (caveat ii).** Every decryption is gated on a fresh,
   SPV-verified on-chain eligibility check performed inside the TEE. The check is
   **fail-closed**: if the chain cannot be reached, the TEE denies decryption rather
   than honour a stale "eligible" state. This defeats the airgap-to-freeze attack.

3. **Output boundary (caveat iii).** The TEE releases consumable **output-boundary**
   output (a rendered frame, a bounded audio chunk).
   The system does not prevent output-boundary capture.
   A holder may screen-capture, record, or re-photograph their own permitted output.
   The system defeats key theft, bulk-plaintext theft, and future-access continuation
   after revocation — it does not defeat a holder capturing the output they are
   permitted to see.

Content a holder has already decrypted and observed is outside the system's reach;
the system makes no claim to the contrary.

The token policy MAY enable a per-session forensic watermark on the gated output,
bound to the holder identity and session (REQ-OUT-V2-002). This is traceability and
deterrent only — it lets a leaked output be attributed to a holder/session; it does
not prevent output-boundary capture.

## Multi-party / tee-hsm trust base (revision 3)

The pinned deployment uses a TEE-backed HSM (cloud KMS + attested enclaves) for key
custody and a multi-party operator federation for authority. This **changes** the
trust base, stated exactly:

- **tee-hsm residual:** the cloud provider operating the KMS/enclave and the
  KMS/enclave attestation root are in the trust base; a provider or attestation-root
  compromise can defeat custody.
- **Collusion bound:** authority is threshold-distributed k-of-N across operator
  parties. This removes single-party trust but introduces a collusion bound: **k**
  colluding parties (or k parties whose providers are jointly compromised) can defeat
  the system. Security holds only against up to **k − 1** colluding/compromised
  parties. Operators spread parties across distinct providers and jurisdictions so no
  single provider holds k. The system does not claim security at or beyond k
  colluding parties.
- **Sub-quorum:** below quorum the federation fails cleanly — no unilateral action,
  never fail-open.

## Threat model

The full per-threat model (attacker capability, mitigation, residual, test) is built
out in Step 7 and revision-3 Section C, traced in `docs/RTM.csv`. Summary of the
standing residual risks accepted and disclosed: TEE compromise (caveat i),
output-boundary capture (caveat iii), tee-hsm provider / attestation-root compromise,
and ≥ k operator collusion. None is silently held.
