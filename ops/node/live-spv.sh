#!/usr/bin/env bash
# Extract the real SPV inputs (block header + merkle branch) for a confirmed txid from
# the live BSV node and print them as the whitespace-separated token line the build's
# `rnft-cli verify-spv` consumes:
#   height txid index version prev merkleroot time bits(dec) nonce nsiblings sib...
# The regtest blocks here carry the coinbase + one tx, so the branch is a single
# sibling. Run inside WSL2. Usage: live-spv.sh <txid>
set -e
BIN="$HOME/bsv/bitcoin-sv-1.2.2/bin"
CLI=("$BIN/bitcoin-cli" "-datadir=$HOME/.bsv-regtest")
TXID="$1"

BLOCKHASH=$("${CLI[@]}" getrawtransaction "$TXID" 1 | python3 -c 'import json,sys;print(json.load(sys.stdin)["blockhash"])')
"${CLI[@]}" getblock "$BLOCKHASH" 1 > /tmp/blk.json
"${CLI[@]}" getblockheader "$BLOCKHASH" > /tmp/hdr.json

python3 - "$TXID" <<'PY'
import json, sys
txid = sys.argv[1]
blk = json.load(open('/tmp/blk.json'))
hdr = json.load(open('/tmp/hdr.json'))
txs = blk['tx']
idx = txs.index(txid)
siblings = [t for t in txs if t != txid]   # 2-tx block: one sibling
height = blk['height']
version = hdr['version']
prev = hdr['previousblockhash']
mroot = hdr['merkleroot']
time = hdr['time']
bits = int(hdr['bits'], 16)
nonce = hdr['nonce']
toks = [height, txid, idx, version, prev, mroot, time, bits, nonce, len(siblings)] + siblings
print(' '.join(str(x) for x in toks))
PY
