#!/usr/bin/env bash
# Read-only source drift rehearsal; expressly NOT for the actual tablet.
set -euo pipefail
umask 077
expected=70bb439b433ee990c1b356d994432c1e808bc075
[[ $# -eq 1 ]] || { echo "usage: $0 /tmp/rust-stage-cutover-..."; exit 2; }
root="$(realpath -e -- "$1")"
[[ "$root" = "$1" && "$root" = /tmp/rust-stage-cutover-* && ! -L "$root" ]]
[[ "$(stat -c '%u:%a' -- "$root")" = "$(id -u):700" ]]
[[ ! -L "$root/SYNTHETIC_ONLY" && -f "$root/SYNTHETIC_ONLY" ]]
[[ "$(stat -c '%u:%a:%h' "$root/SYNTHETIC_ONLY")" = "$(id -u):600:1" ]]
[[ "$(cat "$root/SYNTHETIC_ONLY")" = "PUBLIC_SOURCE_FIXTURE_ONLY_V1" ]]
ref="$root/reference"; observed="$root/observed"
for p in "$ref" "$observed"; do
  [[ "$(realpath -e "$p")" = "$p" && ! -L "$p" && -d "$p/.git" && ! -L "$p/.git" ]]
  [[ "$(git -C "$p" rev-parse --show-toplevel)" = "$p" ]]
done
# Suppress optional index writes and external Git hooks/config sources.
export GIT_OPTIONAL_LOCKS=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
gitref="$(git -C "$ref" rev-parse HEAD)"
[[ "$gitref" = "$expected" ]] || { echo "reference commit mismatch"; exit 3; }
actual="$(git -C "$observed" rev-parse HEAD)"
printf 'reference_commit=%s\nobserved_head=%s\n' "$gitref" "$actual"
# Compare only tracked public source in a narrow runtime-file allowlist.
# Never inspect untracked files, env, auth, device profiles, database or logs.
# No git diff bodies, commit messages, or secret config are emitted.
declare -A seen=()
while IFS= read -r -d '' path; do
  case "$path" in
    *.py|bin/eclipse-bridge|bin/BRIDGE-managed|rust-experiment/src/*.rs|rust-experiment/Cargo.toml|rust-experiment/Cargo.lock) ;;
    *) continue ;;
  esac
  [[ "$path" =~ ^[A-Za-z0-9_./-]+$ && "$path" != /* && "$path" != *..* ]] || { echo "invalid tracked path"; exit 4; }
  seen["$path"]=1
done < <(git -C "$ref" ls-tree -rz --name-only "$gitref"; git -C "$observed" ls-files -z)
count=0; changed=0; missing=0; unsafe=0
while IFS= read -r path; do
  [[ -n "$path" ]] || continue
  count=$((count+1))
  # Reference bytes come from immutable committed objects, not the ref worktree.
  if ! git -C "$ref" cat-file -e "$gitref:$path" 2>/dev/null; then
    printf 'ADDED_TRACKED %s\n' "$path"; changed=$((changed+1)); continue
  fi
  old="$(git -C "$ref" cat-file blob "$gitref:$path" | sha256sum | cut -d' ' -f1)"
  full="$observed/$path"
  if [[ ! -e "$full" && ! -L "$full" ]]; then
    printf 'MISSING %s\n' "$path"; missing=$((missing+1)); continue
  fi
  if [[ ! -f "$full" || -L "$full" || "$(realpath -e "$full")" != "$full" || "$(stat -c %h "$full")" != 1 ]]; then
    printf 'UNSAFE %s\n' "$path"; unsafe=$((unsafe+1)); continue
  fi
  current="$(sha256sum "$full" | cut -d' ' -f1)"
  if [[ "$old" != "$current" ]]; then
    printf 'MODIFIED %s committed_sha256=%s observed_sha256=%s\n' "$path" "$old" "$current"; changed=$((changed+1))
  fi
done < <(printf '%s\n' "${!seen[@]}" | LC_ALL=C sort)
printf 'tracked_runtime_files=%d modified_or_added=%d missing=%d unsafe=%d\n' "$count" "$changed" "$missing" "$unsafe"
# Unchanged files do not prove active process provenance or production readiness.
if [[ "$actual" != "$expected" || "$changed" -gt 0 || "$missing" -gt 0 || "$unsafe" -gt 0 ]]; then
  echo "gate=HOLD_SOURCE_RECONCILIATION"; exit 10
fi
echo "gate=PUBLIC_SOURCE_MATCH_ONLY"
