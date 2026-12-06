#!/usr/bin/env bash
set -eu
umask 077
mode=${1:-trial}
repo=rmtaa0916/eclipse-bridge-diagnostics
state="$HOME/.bridge-phone/state"
root="$state/trace-trials"
command -v gh >/dev/null
command -v python >/dev/null
[ "$(gh repo view "$repo" --json visibility --jq .visibility)" = PRIVATE ] || { echo PRIVATE_REPO_REQUIRED; exit 2; }
mkdir -p "$root"
case "$mode" in
trial)
  [ -x "$state/native_health.bin" ] || { echo NATIVE_BINARY_MISSING; exit 2; }
  trial=$(mktemp -d "$root/run.XXXXXXXX")
  printf '%s\n' "$trial" > "$root/latest.tmp"
  mv "$root/latest.tmp" "$root/latest"
  printf '{"schema":2,"test":"native_trace_trial","target_s":120,"assessment":"START_REQUESTED","note":"Start receipt only; worker liveness not yet verified."}\n' > "$trial/start.json"
  gh issue create --repo "$repo" --title "Native traced trial $(date -u +%Y%m%dT%H%M%SZ)" --body-file "$trial/start.json" > "$trial/issue.tmp"
  mv "$trial/issue.tmp" "$trial/issue"
  cat "$trial/issue"
  rc=0
  "$state/native_health.bin" "$trial" 120 || rc=$?
  printf '%s\n' "$rc" > "$trial/exit.tmp"
  mv "$trial/exit.tmp" "$trial/exit"
  ;;
upload)
  trial=$(cat "$root/latest")
  case "$trial" in "$root"/run.*) ;; *) echo INVALID_TRIAL_PATH; exit 2;; esac
  [ -d "$trial" ] || exit 2
  ;;
*) echo 'usage: native_trace_trial.sh trial|upload'; exit 2;;
esac
issue=$(cat "$trial/issue")
case "$issue" in "https://github.com/$repo/issues/"*) ;; *) echo INVALID_RECEIPT_URL; exit 2;; esac
number=${issue##*/}
case "$number" in ''|*[!0-9]*) echo INVALID_RECEIPT_NUMBER; exit 2;; esac
python - "$trial" > "$trial/receipt.tmp" <<'PY'
import datetime, json, math, pathlib, sys
p = pathlib.Path(sys.argv[1])
r = {'schema': 2, 'test': 'native_trace_trial', 'target_s': 120,
     'reported_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat()}
try:
    data = json.loads((p/'native_health.json').read_text())
except (OSError, ValueError):
    data = {}
if not isinstance(data, dict):
    data = {}
for k in ('samples','elapsed_s','max_gap_s','peak_rss_kib','cpu_s'):
    v = data.get(k)
    if type(v) in (int,float) and math.isfinite(v) and v >= 0:
        r[k] = v
r['last_worker_state'] = data.get('mode') if data.get('mode') in ('DONE','RUNNING') else 'UNKNOWN'
try:
    rc = int((p/'exit').read_text())
    r['exit_code'] = rc if 0 <= rc <= 255 else None
except (OSError, ValueError):
    r['exit_code'] = None
if r['exit_code'] is None:
    r['assessment'] = 'INCOMPLETE'
    r['note'] = 'Last saved checkpoint only; current liveness not established.'
elif r['exit_code'] == 0 and r['last_worker_state'] == 'DONE' and r.get('elapsed_s',0) >= 120 and r.get('max_gap_s',999) <= 10:
    r['assessment'] = 'PASS'
else:
    r['assessment'] = 'FAIL'
print(json.dumps(r, indent=2, allow_nan=False))
PY
mv "$trial/receipt.tmp" "$trial/receipt.json"
gh issue edit "$number" --repo "$repo" --body-file "$trial/receipt.json"
cat "$trial/receipt.json"
