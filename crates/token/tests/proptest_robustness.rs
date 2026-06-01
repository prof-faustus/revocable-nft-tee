//! Property-based robustness for the canonical deserializer (REQ-TST depth, the
//! offline analogue of the fuzz target). `TokenRecord::decode` MUST never panic on
//! arbitrary bytes, and `decode(encode(r)) == r` for every well-formed record.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use proptest::prelude::*;
use token::{Carriage, RecordKind, TokenId, TokenRecord};

fn kind_strategy() -> impl Strategy<Value = RecordKind> {
    prop_oneof![
        Just(RecordKind::Issue),
        Just(RecordKind::Transfer),
        Just(RecordKind::Burn),
    ]
}

prop_compose! {
    fn record_strategy()(
        kind in kind_strategy(),
        id in any::<[u8; 32]>(),
        owner in any::<[u8; 33]>(),
        scheme in any::<u32>(),
        kg in any::<[u8; 32]>(),
        commit in any::<[u8; 32]>(),
        onchain in any::<bool>(),
        seq in any::<u32>(),
        title in "[ -~]{0,64}",
    ) -> TokenRecord {
        TokenRecord {
            kind,
            token_id: TokenId::from_bytes(id),
            owner,
            content_scheme: scheme,
            keygraph_ref: kg,
            content_commitment: commit,
            carriage: if onchain { Carriage::OnChain } else { Carriage::External },
            seq,
            title,
        }
    }
}

proptest! {
    // decode never panics on arbitrary input (returns Ok or Err).
    #[test]
    fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = TokenRecord::decode(&bytes);
    }

    // encode then decode is the identity for every well-formed record.
    #[test]
    fn encode_decode_roundtrip(rec in record_strategy()) {
        let encoded = rec.encode();
        let decoded = TokenRecord::decode(&encoded).expect("well-formed record decodes");
        prop_assert_eq!(decoded, rec);
    }

    // truncating any well-formed encoding is rejected, never panics.
    #[test]
    fn truncation_is_rejected(rec in record_strategy()) {
        let encoded = rec.encode();
        if !encoded.is_empty() {
            let truncated = &encoded[..encoded.len() - 1];
            prop_assert!(TokenRecord::decode(truncated).is_err());
        }
    }
}
