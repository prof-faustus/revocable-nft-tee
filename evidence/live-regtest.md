# Live on-chain execution — self-hosted BSV node (regtest)

The build's token transactions and SPV verification were exercised against a **real
Bitcoin SV node** (v1.2.2), not a fixture or a mock. The node mines its own coins
(no faucet) so the lifecycle is broadcast and confirmed under genuine BSV consensus.

- node: Bitcoin SV v1.2.2, chain `regtest`
- bring-up / broadcast / SPV scripts: `ops/node/` (run inside WSL2)

## 1. Token issuance transaction — broadcast and confirmed

The build emitted a real issuance transaction (`rnft-cli emit-issuance`): the owner
P2PKH control output plus the canonical `TokenRecord` OP_FALSE OP_RETURN data carrier.
The node funded, signed, and accepted it under real consensus, then mined it.

- `token_id`   = `4d8e6fd76f2ac2086c0318dcf1ab702fc231c4ab0c366bc4ac00791d4f547e88`
- `issuance_txid` = `7c25d9c03896001906a72ce21a0e19e4725351acd6435e353d6d21093e1efeba`
- block        = `6591c8f293274eab3bc74ebddcc67948e84b1489f4a476cb002f4e47f9980c3c`
- confirmations = 1
- OP_RETURN asm = `0 OP_RETURN 524e465401004d8e6fd76f2ac2086c0318dcf1ab702fc231c4ab0c366bc4ac00791d4f547e88...`
  - `524e4654` = `RNFT` magic · `01` version · `00` kind=Issue · then the 32-byte
    `token_id` — the exact bytes `TokenRecord::encode()` produces.

This proves the build's on-chain token encoding and control output are valid under
**real BSV consensus** and mined into a real block.

## 2. SPV inclusion — verified by the build's own code against live node data

The real block header and merkle branch for the issuance tx were extracted from the
running node (`ops/node/live-spv.sh`) and verified by the build's
`bsv::verify_against_chain` (via `rnft::spv_verify`) — the same code path the
fail-closed freshness gate and the chain-authoritative check use.

- height = 236, leaf index = 1
- merkle root (anchored in the header) = `d40df56a3f75b771e8e54c937ed886f79c6733dc39bc2c3f17310ce55de1eff1`
- sibling (coinbase) = `cae8df2297b63a02d0319dd46b48e12544801305e7daec53497fc46ceb542abd`
- result: **SPV PASS — tx included, anchored to the header at height 236**

The exact captured token line is committed and re-verified offline by
`crates/cli/tests/live_spv_test.rs`, so the build's SPV is exercised against genuine
on-chain data (not only the v1 block-181 fixture), and a tampered branch is rejected.

## Reproduce

```
# in WSL2 (the BSV v1.2.2 Linux node extracted to $HOME/bsv):
TX=$(cargo run -p cli -- emit-issuance | awk '/^tx /{print $2}')
bash ops/node/broadcast-issuance.sh "$TX"            # broadcast + confirm
bash ops/node/live-spv.sh <issuance_txid> | cargo run -p cli -- verify-spv   # SPV PASS
```
