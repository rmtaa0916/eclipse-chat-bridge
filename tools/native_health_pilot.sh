#!/usr/bin/env bash
set -eu
umask 077
state="$HOME/.bridge-phone/state"
svc="$PREFIX/var/service/bridge-phone-health"
backup="$state/native-health-backup"
case "$state:$svc:$PREFIX" in *[!a-zA-Z0-9_./:-]*) echo UNSUPPORTED_PATH; exit 2;; esac
status() {
  sv status "$svc" || true
  for f in native_health.json native_exit; do
    if [ -f "$state/$f" ]; then cat "$state/$f"; else echo "$f=MISSING"; fi
  done
}
case "${1:-status}" in
status) status; exit 0;;
restore)
  test -f "$backup/run" && test -f "$backup/finish"
  touch "$svc/down"
  sv -w 8 down "$svc"
  cp -p "$backup/run" "$svc/run.restore"
  cp -p "$backup/finish" "$svc/finish.restore"
  mv "$svc/run.restore" "$svc/run"
  mv "$svc/finish.restore" "$svc/finish"
  echo RESTORED_SERVICE_LEFT_DOWN
  exit 0;;
trial) ;;
*) echo 'usage: native_health_pilot.sh trial|status|restore'; exit 2;;
esac
# Require the previously installed, stopped one-shot pilot. Never enable autostart.
test -f "$svc/down" && test -f "$svc/run" && test -f "$svc/finish"
sv status "$svc" | grep -q '^down:'
test ! -e "$backup" || { echo BACKUP_EXISTS_USE_STATUS_OR_RESTORE; exit 2; }
curl --max-time 30 -fsSL 'https://raw.githubusercontent.com/rmtaa0916/eclipse-chat-bridge/1679d88362779d6f7bdd34fe79703d5fb95b1111/tools/phone_native_health.c' -o "$state/native_health.c"
printf '%s  %s\n' '480d61018cdbca9eb4274879b4d5ed20b3e93e341221c03236036cd48990fa81' "$state/native_health.c" | sha256sum -c -
clang -std=c11 -Wall -Wextra -Werror -Os "$state/native_health.c" -o "$state/native_health.bin"
"$state/native_health.bin" "$state" 5
cat "$state/native_health.json"
echo DIRECT_TEST_PASS
mkdir "$backup"
cp -p "$svc/run" "$svc/finish" "$backup/"
# The down marker remains present throughout; even an interrupted install cannot enable automatic restarts.
printf '#!%s/bin/sh\numask 077\nexec "%s/native_health.bin" "%s" 120\n' "$PREFIX" "$state" "$state" > "$svc/run.native"
printf '#!%s/bin/sh\numask 077\nprintf "exit=%%s signal=%%s\\n" "$1" "$2" > "%s/native_exit.tmp"\nmv "%s/native_exit.tmp" "%s/native_exit"\n' "$PREFIX" "$state" "$state" "$state" > "$svc/finish.native"
chmod 700 "$svc/run.native" "$svc/finish.native"
mv "$svc/run.native" "$svc/run"
mv "$svc/finish.native" "$svc/finish"
rm -f "$state/native_health.json" "$state/native_exit"
sv once "$svc"
echo TRIAL_REQUESTED_NO_RESTART
status
