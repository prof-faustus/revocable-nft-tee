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
