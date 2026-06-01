//! Token transactions (REQ-TOK-V2-002/003/004): issuance, transfer, and burn over
//! BSV, plus owner-authorised spend validation. Signing uses the same v1 seam as
//! every other on-chain signature in the system — `ckd::sign_prehash_der` (low-S +
//! RFC-6979) over the BSV sighash — and the P2PKH spend layout `<sig||flag> <pubkey>`.

use crate::metadata::TokenRecord;
use crate::TokenError;
use bsv::{
    build_data_carrier, hash160, p2pkh, parse_script, push_data, sighash, OutPoint, ScriptOp,
    Transaction, TxIn, TxOut, SIGHASH_ALL, SIGHASH_FORKID,
};
use kst::KeyStore;
use secmem::SecretBytes;

/// The dust value carried by an object/owner control output.
pub const DUST: u64 = 1;
const TX_VERSION: i32 = 2;
const SEQ_FINAL: u32 = 0xffff_ffff;
const FLAG: u8 = SIGHASH_ALL | SIGHASH_FORKID;

/// The current owner control output being spent.
#[derive(Clone, Debug)]
pub struct OwnerOutput {
    /// The outpoint of the owner control output.
    pub outpoint: OutPoint,
    /// Its value in minor units.
    pub value: u64,
    /// The owner public key (compressed) the output locks to.
    pub owner_pub: [u8; 33],
}

/// The P2PKH locking script binding control to an owner public key.
#[must_use]
pub fn owner_locking_script(owner_pub: &[u8; 33]) -> Vec<u8> {
    p2pkh(&hash160(owner_pub))
}

fn priv_array(sk: &SecretBytes) -> Result<[u8; 32], TokenError> {
    sk.expose().try_into().map_err(|_| TokenError::KeyLen)
}

/// Build the issuance transaction (REQ-TOK-V2-002): an owner control output, the
/// metadata data carrier, and optionally the on-chain ciphertext output. Funding
/// inputs and change are the caller's concern.
#[must_use]
pub fn build_issuance(
    funding: Vec<TxIn>,
    owner_pub: &[u8; 33],
    record: &TokenRecord,
    content_output: Option<TxOut>,
) -> Transaction {
    let mut outputs = vec![
        TxOut {
            value: DUST,
            locking_script: owner_locking_script(owner_pub),
        },
        build_data_carrier(&record.encode()),
    ];
    if let Some(co) = content_output {
        outputs.push(co);
    }
    Transaction {
        version: TX_VERSION,
        inputs: funding,
        outputs,
        locktime: 0,
    }
}

fn sign_owner_input(
    tx: &mut Transaction,
    index: usize,
    prior: &OwnerOutput,
    sk: &[u8; 32],
) -> Result<(), TokenError> {
    let script_code = owner_locking_script(&prior.owner_pub);
    let digest =
        sighash(tx, index, &script_code, prior.value, FLAG).map_err(|_| TokenError::MalformedTx)?;
    let mut sig =
        ckd::sign_prehash_der(sk, digest.internal()).map_err(|_| TokenError::WrongSigner)?;
    sig.push(FLAG);
    let mut unlock = Vec::new();
    push_data(&mut unlock, &sig);
    push_data(&mut unlock, &prior.owner_pub);
    let input = tx.inputs.get_mut(index).ok_or(TokenError::MalformedTx)?;
    input.unlocking_script = unlock;
    Ok(())
}

/// Build a transfer (REQ-TOK-V2-003): spend the current-owner output into a new
/// output locking to the new owner, recording the transfer record, signed by the
/// current owner.
///
/// # Errors
/// [`TokenError::KeyLen`] / [`TokenError::WrongSigner`] / [`TokenError::MalformedTx`].
pub fn build_transfer(
    prior: &OwnerOutput,
    new_owner_pub: &[u8; 33],
    record: &TokenRecord,
    signer_priv: &SecretBytes,
) -> Result<Transaction, TokenError> {
    let sk = priv_array(signer_priv)?;
    let mut tx = Transaction {
        version: TX_VERSION,
        inputs: vec![TxIn {
            outpoint: prior.outpoint,
            unlocking_script: Vec::new(),
            sequence: SEQ_FINAL,
        }],
        outputs: vec![
            TxOut {
                value: DUST,
                locking_script: owner_locking_script(new_owner_pub),
            },
            build_data_carrier(&record.encode()),
        ],
        locktime: 0,
    };
    sign_owner_input(&mut tx, 0, prior, &sk)?;
    Ok(tx)
}

/// Build a burn (REQ-TOK-V2-004): spend the owner output to a provably-unspendable
/// retire output (OP_FALSE OP_RETURN), recording the burn record. No successor owner
/// output is created.
///
/// # Errors
/// [`TokenError::KeyLen`] / [`TokenError::WrongSigner`] / [`TokenError::MalformedTx`].
pub fn build_burn(
    prior: &OwnerOutput,
    record: &TokenRecord,
    signer_priv: &SecretBytes,
) -> Result<Transaction, TokenError> {
    let sk = priv_array(signer_priv)?;
    let mut tx = Transaction {
        version: TX_VERSION,
        inputs: vec![TxIn {
            outpoint: prior.outpoint,
            unlocking_script: Vec::new(),
            sequence: SEQ_FINAL,
        }],
        outputs: vec![build_data_carrier(&record.encode())],
        locktime: 0,
    };
    sign_owner_input(&mut tx, 0, prior, &sk)?;
    Ok(tx)
}

/// Validate that input 0 spends `prior` and is authorised by the **current owner**
/// (REQ-TOK-V2-003, REQ-SEC-V2-006). A spend signed by any other key is rejected.
///
/// # Errors
/// [`TokenError::WrongSigner`] if the signer is not the current owner or the
/// signature is invalid; [`TokenError::MalformedTx`] on structural problems.
pub fn validate_spend(tx: &Transaction, prior: &OwnerOutput) -> Result<(), TokenError> {
    let input = tx.inputs.first().ok_or(TokenError::MalformedTx)?;
    if input.outpoint != prior.outpoint {
        return Err(TokenError::MalformedTx);
    }
    let script_code = owner_locking_script(&prior.owner_pub);
    let digest =
        sighash(tx, 0, &script_code, prior.value, FLAG).map_err(|_| TokenError::MalformedTx)?;
    match parse_script(&input.unlocking_script)
        .map_err(|_| TokenError::MalformedTx)?
        .as_slice()
    {
        [ScriptOp::Push(sig_flag), ScriptOp::Push(pubkey)] => {
            if pubkey.as_slice() != prior.owner_pub.as_slice() {
                return Err(TokenError::WrongSigner);
            }
            let der_len = sig_flag
                .len()
                .checked_sub(1)
                .ok_or(TokenError::MalformedTx)?;
            let der = sig_flag.get(..der_len).ok_or(TokenError::MalformedTx)?;
            if ckd::verify_der_prehash(pubkey, digest.internal(), der) {
                Ok(())
            } else {
                Err(TokenError::WrongSigner)
            }
        }
        _ => Err(TokenError::MalformedTx),
    }
}

/// Crypto-shred a token's content key (REQ-TOK-V2-004) via the v1 keystore, making
/// the content permanently undecryptable. Irreversible.
///
/// # Errors
/// [`TokenError::KeyStore`] if the keystore delete fails.
pub fn crypto_shred<K: KeyStore>(store: &mut K, content_key_id: &str) -> Result<(), TokenError> {
    store
        .delete(content_key_id)
        .map_err(|_| TokenError::KeyStore)
}
