#!/usr/bin/env bash
# Scratch smoke harness. Not a deliverable.
set -u
cd F:/src/QuickRelay

PORT=38791
LOG=.local/server.log
: > "$LOG"

./target/release/quickrelay.exe \
  --listening-ip 127.0.0.1 \
  --listening-port "$PORT" \
  --workers 2 \
  --udp-rbuf-size 0 \
  --shutdown-after 8 > "$LOG" 2>&1 &
SRV=$!
echo "server pid=$SRV"

sleep 3

if kill -0 "$SRV" 2>/dev/null; then
  echo "ALIVE after 3s (daemon-safe: no --control-stdin, non-terminal stdin)"
else
  echo "DIED after 3s"; cat "$LOG"; exit 1
fi

echo "--- smoke ---"
python .local/smoke_stun.py 127.0.0.1:"$PORT"
SMOKE=$?
echo "smoke exit=$SMOKE"

echo "--- log so far ---"
cat "$LOG"

echo "--- waiting for clean self-shutdown (30s cap) ---"
wait "$SRV"
echo "server exit=$?"

echo "--- final log ---"
cat "$LOG"
