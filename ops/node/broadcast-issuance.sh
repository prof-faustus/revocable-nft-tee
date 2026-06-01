#!/usr/bin/env bash
# Broadcast a revocable-nft-tee token-issuance transaction on the live self-hosted
# BSV regtest node, proving the build's token outputs (owner P2PKH control output +
# canonical TokenRecord OP_FALSE OP_RETURN data carrier) are valid under real BSV
# consensus. Run inside WSL2. Usage: broadcast-issuance.sh <unsigned_tx_hex>
set -e
BIN="$HOME/bsv/bitcoin-sv-1.2.2/bin"
CLI=("$BIN/bitcoin-cli" "-datadir=$HOME/.bsv-regtest")
RAW="$1"
MINER="mkVwrhRAdZ21gwcjPFqhfLrWoAJ8PTVNaw"

"${CLI[@]}" getblockcount >/dev/null || { echo "node not reachable"; exit 1; }

# ensure the wallet has spendable, mature coins (mine to a wallet address).
ADDR=$("${CLI[@]}" getnewaddress 2>/dev/null || echo "$MINER")
BAL=$("${CLI[@]}" getbalance)
echo "wallet_balance=$BAL"
if [ "$(printf '%.0f' "$BAL")" -lt 1 ]; then
  echo "mining 110 blocks to fund the wallet..."
  "${CLI[@]}" generatetoaddress 110 "$ADDR" >/dev/null
fi

echo "=== funding the issuance tx ==="
FUNDED=$("${CLI[@]}" fundrawtransaction "$RAW" | python3 -c 'import json,sys;print(json.load(sys.stdin)["hex"])')
echo "=== signing ==="
SIGNED=$("${CLI[@]}" signrawtransaction "$FUNDED" | python3 -c 'import json,sys;print(json.load(sys.stdin)["hex"])')
echo "=== broadcasting ==="
TXID=$("${CLI[@]}" sendrawtransaction "$SIGNED")
echo "issuance_txid=$TXID"

echo "=== mining 1 block to confirm ==="
BLOCK=$("${CLI[@]}" generatetoaddress 1 "$ADDR" | python3 -c 'import json,sys;print(json.load(sys.stdin)[0])')
CONF=$("${CLI[@]}" getrawtransaction "$TXID" 1 | python3 -c 'import json,sys;print(json.load(sys.stdin).get("confirmations","MISSING"))')
echo "block=$BLOCK"
echo "confirmations=$CONF"

echo "=== the OP_RETURN data output carries the canonical TokenRecord ==="
"${CLI[@]}" getrawtransaction "$TXID" 1 \
  | python3 -c 'import json,sys
tx=json.load(sys.stdin)
for o in tx["vout"]:
    a=o["scriptPubKey"].get("asm","")
    if a.startswith("0 OP_RETURN") or "OP_RETURN" in a:
        print("op_return_asm="+a[:120])'
echo "height=$("${CLI[@]}" getblockcount)"
