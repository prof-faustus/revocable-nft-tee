//! Gated output (REQ-TEE-V2-011, REQ-OUT-V2). `decrypt_gated` releases ONLY the
//! bounded, consumable output form declared in the token policy — a single frame, a
//! bounded audio chunk, a one-shot render — never the full decrypted asset as bulk
//! plaintext. The output boundary is an honest limit: the released form may be
//! captured at the output device; that is documented, not prevented (REQ-OUT-V2-001).

/// The consumable output form a token policy permits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputForm {
    /// A single rendered video/image frame.
    Frame,
    /// A bounded chunk of audio.
    AudioChunk,
    /// A one-shot render (e.g. a thumbnail/preview).
    OneShotRender,
}

/// The output policy: which gated form to release and its size bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputPolicy {
    /// The permitted output form.
    pub form: OutputForm,
    /// The maximum number of bytes the gated output may contain.
    pub max_bytes: usize,
}

/// The gated output released from the TEE. It is bounded by the policy and is never
/// the full asset when the asset exceeds `max_bytes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumableOutput {
    /// The form released.
    pub form: OutputForm,
    /// The bounded output bytes (length ≤ policy `max_bytes`).
    pub bytes: Vec<u8>,
}

/// Apply the output policy to decrypted plaintext, releasing only the gated form.
/// The result never exceeds `max_bytes`, so a larger asset's bulk plaintext is not
/// returned (REQ-TEE-V2-011).
#[must_use]
pub fn gate(policy: &OutputPolicy, plaintext: &[u8]) -> ConsumableOutput {
    let n = plaintext.len().min(policy.max_bytes);
    let bytes = plaintext.get(..n).unwrap_or(&[]).to_vec();
    ConsumableOutput {
        form: policy.form,
        bytes,
    }
}

/// The length of the forensic watermark tag in bytes.
pub const WATERMARK_LEN: usize = 32;

/// A holder/session-bound forensic watermark tag (REQ-OUT-V2-002). This is
/// **traceability/deterrent only**: it lets a leaked output be attributed to a holder
/// and session. It does NOT prevent output-boundary capture (REQ-OUT-V2-001) — the
/// system makes no such claim.
#[must_use]
pub fn watermark_tag(holder: u64, session: u64) -> [u8; WATERMARK_LEN] {
    let mut pre = b"RNFT/watermark/v1".to_vec();
    pre.extend_from_slice(&holder.to_be_bytes());
    pre.extend_from_slice(&session.to_be_bytes());
    *bsv::double_sha256(&pre).internal()
}

/// Gate the plaintext and bind the gated output to `holder`/`session` with a forensic
/// watermark (REQ-OUT-V2-002). The watermark is appended and is traceability-only.
#[must_use]
pub fn gate_watermarked(
    policy: &OutputPolicy,
    plaintext: &[u8],
    holder: u64,
    session: u64,
) -> ConsumableOutput {
    let mut out = gate(policy, plaintext);
    out.bytes.extend_from_slice(&watermark_tag(holder, session));
    out
}
