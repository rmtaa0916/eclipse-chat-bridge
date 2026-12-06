#!/usr/bin/env bash
set -eu
umask 077
mode=${1:-trial}
repo=${2:?Specify private diagnostics repository owner/name}
state="$HOME/.bridge-phone/state"
root="$state/report-trial"
case "$mode" in trial|upload) ;; *) echo 'Usage: native_report_trial.sh trial|upload owner/repo'; exit 2;; esac
command -v gh >/dev/null
command -v python >/dev/null
[ "$(gh repo view "$repo" --json visibility --jq .visibility)" = PRIVATE ] || { echo PRIVATE_REPO_REQUIRED; exit 2; }
mkdir -p "$root"
if [ "$mode" = trial ]; then
  [ -x "$state/native_health.bin" ] || { echo NATIVE_BINARY_MISSING; exit 2; }
  trial=$(mktemp -d "$root/run.XXXXXXXX")
  printf '%s\n' "$trial" > "$root/latest.tmp"
  mv "$root/latest.tmp" "$root/latest"
  printf 'TRIAL_STARTED\n'
  rc=0
  "$state/native_health.bin" "$trial" 60 || rc=$?
  printf '%s\n' "$rc" > "$trial/exit.tmp"
  mv "$trial/exit.tmp" "$trial/exit"
else
  trial=$(cat "$root/latest")
  case "$trial" in "$root"/run.*) ;; *) echo INVALID_TRIAL_PATH; exit 2;; esac
  [ -d "$trial" ] || exit 2
fi
if [ -s "$trial/uploaded" ]; then
  cat "$trial/uploaded"
  exit 0
fi
python - "$trial" > "$trial/receipt.json.tmp" <<'PY'
import json, math, pathlib, sys
p = pathlib.Path(sys.argv[1])
r = {'schema': 1, 'test': 'direct_native_foreground', 'target_s': 60}
try:
    data = json.loads((p/'native_health.json').read_text())
except (OSError, ValueError):
    data = {}
for k in ('samples','elapsed_s','max_gap_s','peak_rss_kib','cpu_s'):
    v = data.get(k)
    if type(v) in (int,float) and math.isfinite(v) and v >= 0:
        r[k] = v
r['worker_state'] = data.get('mode') if data.get('mode') in ('DONE','RUNNING') else 'UNKNOWN'
try:
    rc = int((p/'exit').read_text())
    r['exit_code'] = rc if 0 <= rc <= 255 else None
except (OSError, ValueError):
    r['exit_code'] = None
r['assessment'] = ('PASS' if r['exit_code'] == 0 and r['worker_state'] == 'DONE' and r.get('max_gap_s', 999) <= 10 and r.get('elapsed_s', 0) >= 60 else 'FAIL' if r['exit_code'] is not None else 'INCOMPLETE')
print(json.dumps(r, indent=2, allow_nan=False))
PY
mv "$trial/receipt.json.tmp" "$trial/receipt.json"
cat "$trial/receipt.json"
# The user explicitly invokes this bounded upload; no scheduled sender.
gh issue create --repo "$repo" --title "Native foreground trial $(date -u +%Y%m%dT%H%M%SZ)" --body-file "$trial/receipt.json" > "$trial/uploaded.tmp"
mv "$trial/uploaded.tmp" "$trial/uploaded"
cat "$trial/uploaded"
