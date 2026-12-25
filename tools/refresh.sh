#!/bin/sh
# Daily refresh of iot.idarti.com: newest code from main, a new snapshot from NVD and CISA KEV, checks, build, deploy.
#   tools/refresh.sh            refresh and deploy
#   tools/refresh.sh --build    refresh and build only (no upload)
# Runs only in its own clone, marked by the file ../refresh-clone, because it resets that clone to origin/main.
# The snapshots are kept next to the clone (../data), not in git: 7 MB a day would swamp the repository.
# Setup and logs: deploy/firmproof-refresh.service.
set -eu

main() {
  cd "$(dirname "$0")/.."
  root=$(pwd)
  state="$root/../data"
  [ -f "$root/../refresh-clone" ] || { echo "refresh: $root is not the refresh clone, nothing done" >&2; exit 1; }
  exec 9>"$root/../lock"
  flock -n 9 || { echo "refresh: another run is active" >&2; exit 1; }

  git fetch -q origin main
  git reset -q --hard origin/main

  cd "$root/services/cve-oracle"
  bun install --frozen-lockfile >/dev/null
  # the last good snapshot is what the new one is compared with (src/guard.ts)
  mkdir -p "$state"
  if [ -f "$state/latest.json" ]; then cp "$state"/*.json data/; fi
  if [ -f "$state/cve-records" ]; then cp "$state/cve-records" data/.cve-records.json; fi
  bun src/build.ts
  cp data/.cve-records.json "$state/cve-records"
  snapshot=$(bun -p 'require("./data/latest.json").snapshot')
  scores=$(bun -p 'require("./data/latest.json").scores')
  bun src/verify.ts "data/$snapshot" "data/$scores"
  # the root goes into Bitcoin (src/stamp.ts). A silent calendar is no error there, the next day catches up. An error
  # means that the history could not be read or written: it stays untouched, and the security data still goes out.
  bun src/stamp.ts "$state/ledger" || echo "refresh: STAMP FAILED, look at $state/ledger/stamps.json" >&2

  cd "$root/apps/console"
  npm ci --no-audit --no-fund --silent
  npm run build
  if [ "${1:-}" = "--build" ]; then
    echo "refresh: built $snapshot (not deployed)"
    exit 0
  fi
  WRANGLER_SEND_METRICS=false npx --yes wrangler@4 deploy

  cd "$root/services/cve-oracle/data"
  cp "$snapshot" "$scores" console.json "$state/"
  cp latest.json "$state/latest.json"
  # 30 days are enough to look back
  find "$state" -name 's*-20*.json' -mtime +30 -delete
  echo "refresh: published $snapshot"
}

main "$@"
