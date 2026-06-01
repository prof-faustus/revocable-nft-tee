#!/usr/bin/env bash
BIN="$HOME/bsv/bitcoin-sv-1.2.2/bin"
C=("$BIN/bitcoin-cli" "-datadir=$HOME/.bsv-regtest")
echo "height=$("${C[@]}" getblockcount)"
echo "balance=$("${C[@]}" getbalance)"
echo "unspent=$("${C[@]}" listunspent | grep -c '"txid"')"
for m in fundrawtransaction signrawtransaction signrawtransactionwithwallet sendrawtransaction createrawtransaction; do
  if "${C[@]}" help "$m" >/dev/null 2>&1; then echo "HAS $m"; else echo "NO  $m"; fi
done
