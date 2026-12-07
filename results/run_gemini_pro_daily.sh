#!/bin/bash
# 2026-12-07: Gemini 3.1 Pro, key cells only, within the Tier-1 limit of 250 requests per day (resets at midnight
# Pacific time). Each round runs the cells (resuming), then waits for the next reset, until no call is left.
# Cells: plain T0, S7, R7 (R7's prompt equals S7's, so it comes from the cache) and false alerts; retrieve S7, R7.
# Usage: run_gemini_pro_daily.sh [all|plain|retrieve] [key file]; run one process at a time, so the cap holds.
# The second key's prepaid balance ran out on 2026-12-07; only the original key is used, with a total cap.
cd "$(dirname "$0")/.."
M=gemini-3.1-pro; PY=".venv/bin/python -u -W ignore"
PART=${1:-all}
# Total spend cap shared by both halves (estimated CNY), so the prepaid balance is not overdrawn again.
CAP=${GEMINI_CAP:-50}; SPENT=results/ext_${M}_spent.txt; touch $SPENT
spent() { awk '{s+=$1} END{printf "%.2f", s+0}' $SPENT; }
step() {  # run one triage.run step with the remaining budget and record its spend
  local left; left=$(python3 -c "print(max(0, $CAP - $(spent)))")
  if python3 -c "import sys; sys.exit(0 if $left < 1 else 1)"; then echo "CAP REACHED ($(spent) of $CAP CNY)"; exit 0; fi
  $PY -m triage.run $A "$@" --budget $left 2>&1 | tee /dev/stderr | grep -o "estimated spend this run [0-9.]*" \
    | awk '{print $NF}' >> $SPENT
}
if [ -n "$2" ]; then export SGV_GEMINI_KEY=$(tr -d '\n\r ' < "$2"); fi
A="--tp 280 --fp 120 --seed 2026 --exclude results/pilot/ids.txt --out results/ext_$M --models $M --workers 4"
for round in $(seq 1 12); do
  echo "=== round $round $(date)"
  if [ "$PART" != retrieve ]; then
    step --presentation plain --tp-conditions T0,S7 --fp-conditions T0
    step --presentation plain --tp-conditions R7    --fp-conditions NONE
  fi
  if [ "$PART" != plain ]; then
    step --presentation retrieve --tp-conditions S7,R7 --fp-conditions NONE
  fi
  n=$(wc -l < results/ext_$M/records.jsonl)
  echo "records: $n; estimated spend so far $(spent) of $CAP CNY"
  if python3 - "$M" "$PART" <<'P'
import json, sys, collections
c = collections.Counter()
for l in open(f"results/ext_{sys.argv[1]}/records.jsonl"):
    r = json.loads(l); c[(r["presentation"], r["condition"], r["real"])] += 1
need = {("plain", "T0", True): 280, ("plain", "S7", True): 280, ("plain", "T0", False): 120,
        ("plain", "R7", False): 273, ("retrieve", "S7", True): 280, ("retrieve", "R7", False): 273}
missing = {k: v - c[k] for k, v in need.items() if c[k] < v and sys.argv[2] in (k[0], 'all')}
print("missing:", missing)
sys.exit(0 if not missing else 1)
P
  then echo ALL_DONE; exit 0; fi
  # sleep until 00:10 Pacific (next quota reset)
  secs=$(python3 -c "
import datetime, zoneinfo
tz = zoneinfo.ZoneInfo('America/Los_Angeles'); now = datetime.datetime.now(tz)
nxt = (now + datetime.timedelta(days=1)).replace(hour=0, minute=10, second=0, microsecond=0)
print(int((nxt - now).total_seconds()))")
  echo "waiting $secs s for the quota reset"; sleep $secs
done
