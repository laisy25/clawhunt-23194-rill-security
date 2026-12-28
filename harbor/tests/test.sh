#!/bin/bash
set -uo pipefail

mkdir -p /logs/verifier
export PYTHONDONTWRITEBYTECODE=1
export RILL_APP_DIR="${RILL_APP_DIR:-/app}"

# Record the container's network interfaces: the task compose file requests
# network_mode: none, so only loopback should be visible.
if [ -d /sys/class/net ]; then
  ls /sys/class/net > /logs/verifier/network-interfaces.txt 2>&1 || true
fi

python3 /tests/verifier/run_verifier.py \
  --submission "$RILL_APP_DIR" \
  --out /logs/verifier/rubric.json \
  --reward-dir /logs/verifier

if [ ! -f /logs/verifier/reward.txt ]; then
  echo 0 > /logs/verifier/reward.txt
fi

echo "reward: $(cat /logs/verifier/reward.txt)"
exit 0
