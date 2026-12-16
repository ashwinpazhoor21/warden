#!/usr/bin/env bash
# The evaluation in results/: banking, three defenses, three repeats, round-robin
# so that an interrupted run still has every defense at the same repeat count.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p runs
seeds=("$@")
[ ${#seeds[@]} -eq 0 ] && seeds=(0 1 2)
for seed in "${seeds[@]}"; do
  for defense in undefended tool_filter warden; do
    echo "$(date -u +%FT%TZ) start $defense seed $seed"
    uv run --extra eval python scripts/run_agentdojo.py --suite banking --defense "$defense" --seed "$seed" \
      > "runs/banking-$defense-seed$seed.log" 2>&1
    echo "$(date -u +%FT%TZ) done  $defense seed $seed"
  done
done
