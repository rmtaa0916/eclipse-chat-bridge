#!/data/data/com.termux/files/usr/bin/bash
# ECLIPSE Device Readiness V1 — foreground, non-activating owner review.
# Does not create signing keys, signatures or run the installer.
(
  set -Eeuo pipefail
  REV=4a070ff9700a6075dd9f386bfb92f34acdc8305d
  MANIFEST_SHA=0ec3f939f31b9b07154a3a66f335c75127599a68914ebcd23e305ec1cfbc74e7
  OWNER_SHA=784ac68c843b3aae99453a22cbdfab453a75886e22f4d1c444d326e71c6db85b
  INSTALLER_SHA=e5ecf6764e7da6a514d92c481ddb639f2bddc8afc495f3d787da647a9d4aacea
  APP_SHA=73ddb3e9fb8d9752345f078b7d4ed070041c7537b0cb7e982b134047da004569
  PKG="$HOME/.local/share/eclipse-device-readiness/candidates/$REV"
  KEY="$HOME/.local/share/eclipse-owner/native-release-public.pem"
  START=$SECONDS
  CYAN=''; GREEN=''; AMBER=''; RED=''; RESET=''
  if [[ -t 1 && ${TERM:-dumb} != dumb ]]; then
    CYAN=$'\e[36m'; GREEN=$'\e[32m'; AMBER=$'\e[33m'; RED=$'\e[31m'; RESET=$'\e[0m'
  fi
  pass(){ printf '%sPASS%s | %s\n' "$GREEN" "$RESET" "$1"; }
  fail(){ printf '%sFAILED%s | %s\n' "$RED" "$RESET" "$1"; exit 1; }
  printf '%sECLIPSE / DEVICE READINESS V1%s\n' "$CYAN" "$RESET"
  printf 'Release: %.12s | Objective: native owner review\n' "$REV"
  printf 'Environment: %s\n' "${PREFIX:-unknown}"
  printf '[1/4] Native Termux\n'
  [[ ${PREFIX:-} == /data/data/com.termux/files/usr ]] || fail 'Run in native Termux, not PRoot'
  pass 'Native Termux'
  printf '[2/4] Exact artifact integrity\n'
  [[ -d $PKG && ! -L $PKG ]] || fail 'Candidate absent or unsafe'
  for item in "manifest.txt:$MANIFEST_SHA" "device-owner:$OWNER_SHA" "device-installer:$INSTALLER_SHA" "appium_server.py:$APP_SHA"; do
    file=${item%%:*}; digest=${item#*:}
    [[ -f $PKG/$file && ! -L $PKG/$file ]] || fail "Missing file: $file"
    printf '%s  %s\n' "$digest" "$PKG/$file" | sha256sum -c - --status || fail "Hash mismatch: $file"
  done
  "$PKG/device-installer" check "$PKG" || fail 'Installer integrity refused'
  pass 'Exact artifact manifest and files'
  printf '[3/4] Owner authorization\n'
  STATUS=BLOCKED_NO_OWNER_SIGNATURE
  if [[ -f $KEY && -f $PKG/owner-approval.sig ]]; then
    if openssl pkeyutl -verify -rawin -pubin -inkey "$KEY" -in "$PKG/manifest.txt" -sigfile "$PKG/owner-approval.sig" >/dev/null 2>&1; then
      STATUS=OWNER_SIGNATURE_VERIFIED_NOT_ACTIVATED
    else
      STATUS=BLOCKED_SIGNATURE_INVALID
    fi
  elif [[ ! -f $KEY ]]; then
    STATUS=BLOCKED_TRUSTED_OWNER_KEY_UNAVAILABLE
  fi
  printf '%s%s%s\n' "$AMBER" "$STATUS" "$RESET"
  printf '[4/4] Read-only confirmation receipt\n'
  RECEIPT=$(printf 'ECLIPSE_DEVICE_V1\nREVISION=%s\nMANIFEST_SHA256=%s\nOWNER_AUTHORIZATION=%s\nPRODUCTION_ACTIVATION=NOT_PERFORMED\nELAPSED_SECONDS=%s\n' "$REV" "$MANIFEST_SHA" "$STATUS" "$((SECONDS-START))")
  printf '%s\n' "$RECEIPT"
  if command -v termux-clipboard-set >/dev/null && command -v termux-clipboard-get >/dev/null && printf '%s' "$RECEIPT" | termux-clipboard-set && [[ $(termux-clipboard-get) == "$RECEIPT" ]]; then pass 'RECEIPT_DELIVERY=CLIPBOARD_VERIFIED'; else printf '%sWARNING%s | Copy receipt manually\n' "$AMBER" "$RESET"; fi
  [[ $STATUS == OWNER_SIGNATURE_VERIFIED_NOT_ACTIVATED ]] || exit 2
)
