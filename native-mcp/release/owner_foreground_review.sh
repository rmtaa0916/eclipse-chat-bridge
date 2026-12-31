#!/data/data/com.termux/files/usr/bin/bash
(
set -Eeuo pipefail
umask 077
START=$SECONDS
printf '\033[36mECLIPSE / DEVICE READINESS V1\033[0m\n'
[[ ${PREFIX:-} == /data/data/com.termux/files/usr && -t 0 && -t 1 ]] || { echo 'Native foreground Termux required'; exit 1; }
[[ $(ps -o tpgid= -p "$$" | tr -d ' ') == $(ps -o pgid= -p "$$" | tr -d ' ') ]] || { echo 'Foreground process group required'; exit 1; }
PKG=${1:?Usage: owner_foreground_review.sh PACKAGE EXPECTED_MANIFEST_SHA256}
EXPECTED=${2:?Expected reviewed manifest SHA256 required}
OPERATION=${3:-install}
[[ $OPERATION == install || $OPERATION == rollback ]]
[[ $EXPECTED =~ ^[0-9a-f]{64}$ ]]
[[ -d $PKG && ! -L $PKG ]]
for f in manifest.txt device-installer device-owner appium_server.py; do [[ -f $PKG/$f && ! -L $PKG/$f ]]; done
printf '[1/4] Artifact integrity\n'
[[ $(sha256sum "$PKG/manifest.txt" | cut -d' ' -f1) == "$EXPECTED" ]]
cat "$PKG/manifest.txt"
for pair in 'binary_sha256 device-owner' 'installer_sha256 device-installer' 'appium_sha256 appium_server.py'; do
 read -r field file <<< "$pair"
 digest=$(sed -n "s/^$field=//p" "$PKG/manifest.txt")
 [[ $digest =~ ^[0-9a-f]{64}$ ]]
 [[ $(sha256sum "$PKG/$file" | cut -d' ' -f1) == "$digest" ]]
done
printf '[2/4] Owner confirmation\n'
BASE="$HOME/.local/opt/eclipse-device-readiness"
predecessor=NONE
if [[ -e $BASE/current || -L $BASE/current ]]; then
 [[ -L $BASE/current ]]
 prior=$(readlink "$BASE/current")
 [[ $prior =~ ^versions/([0-9a-f]{40})$ ]]
 prior_commit=${BASH_REMATCH[1]}
 prior_digest=$(sha256sum "$BASE/$prior/manifest.txt" | cut -d' ' -f1)
 predecessor="$prior_commit:$prior_digest"
fi
printf 'Expected predecessor: %s\n' "$predecessor"
read -r -p "Type APPROVE $OPERATION $EXPECTED $predecessor to authorize operation: " answer </dev/tty
[[ $answer == "APPROVE $OPERATION $EXPECTED $predecessor" ]]
DIR="$HOME/.local/share/eclipse-owner"
mkdir -p "$DIR"
KEY="$DIR/device-readiness-private.pem"
PUB="$DIR/device-readiness-public.pem"
exec 9>"$DIR/.device-readiness-enrollment.lock"
flock -n 9
TMP=$(mktemp -d "$DIR/.device-review.XXXXXXXX")
trap 'rm -rf -- "$TMP"' EXIT
printf '[3/4] Encrypted owner authority\n'
if [[ ! -e $KEY && ! -e $PUB ]]; then
 openssl genpkey -algorithm ED25519 -aes-256-cbc -out "$TMP/private.pem" </dev/tty
 openssl pkey -in "$TMP/private.pem" -pubout -out "$TMP/public.pem" </dev/tty
 mv -n "$TMP/private.pem" "$KEY"
 mv -n "$TMP/public.pem" "$PUB"
fi
# Recover a public key publication interrupted after private key installation.
if [[ -f $KEY && ! -L $KEY && ! -e $PUB && ! -L $PUB ]]; then
 openssl pkey -in "$KEY" -pubout -out "$TMP/recovered-public.pem" </dev/tty
 mv -n "$TMP/recovered-public.pem" "$PUB"
fi
[[ -f $KEY && ! -L $KEY && -f $PUB && ! -L $PUB ]]
grep -qx -- '-----BEGIN ENCRYPTED PRIVATE KEY-----' "$KEY"
# Confirm the enrolled public identity matches the encrypted private identity.
openssl pkey -in "$KEY" -pubout -outform DER -out "$TMP/private-public.der" </dev/tty
openssl pkey -pubin -in "$PUB" -outform DER -out "$TMP/enrolled-public.der"
cmp -s "$TMP/private-public.der" "$TMP/enrolled-public.der" || { echo OWNER_KEY_MISMATCH; exit 1; }
nonce=$(openssl rand -hex 32)
expiry=$(( $(date +%s) + 900 ))
printf 'format=ECLIPSE_DEVICE_APPROVAL_V2\noperation=%s\nmanifest_sha256=%s\npredecessor=%s\nnonce=%s\nexpires=%s\n' "$OPERATION" "$EXPECTED" "$predecessor" "$nonce" "$expiry" > "$TMP/approval.txt"
openssl pkeyutl -sign -rawin -inkey "$KEY" -in "$TMP/approval.txt" -out "$TMP/approval.sig" </dev/tty
openssl pkeyutl -verify -rawin -pubin -inkey "$PUB" -in "$TMP/approval.txt" -sigfile "$TMP/approval.sig"
# Publish a complete private package rather than modifying the reviewed input.
mkdir "$TMP/package"
for f in manifest.txt device-installer device-owner appium_server.py; do
 cp -- "$PKG/$f" "$TMP/package/$f"
done
chmod 700 "$TMP/package/device-installer" "$TMP/package/device-owner"
for pair in 'binary_sha256 device-owner' 'installer_sha256 device-installer' 'appium_sha256 appium_server.py'; do
 read -r field file <<< "$pair"
 digest=$(sed -n "s/^$field=//p" "$TMP/package/manifest.txt")
 [[ $digest =~ ^[0-9a-f]{64}$ ]]
 [[ $(sha256sum "$TMP/package/$file" | cut -d' ' -f1) == "$digest" ]]
done
[[ $(sha256sum "$TMP/package/manifest.txt" | cut -d' ' -f1) == "$EXPECTED" ]]
cp "$TMP/approval.txt" "$TMP/package/owner-approval.txt"
cp "$TMP/approval.sig" "$TMP/package/owner-approval.sig"
printf '[4/4] Signed installation\n'
# Retain the exact signed package before invoking the installer.
RECOVERY="$DIR/device-recovery-$nonce"
mv -- "$TMP/package" "$RECOVERY"
sync -f "$DIR"
if "$RECOVERY/device-installer" "$OPERATION" "$RECOVERY"; then
 rm -rf -- "$RECOVERY"
else
 printf 'INSTALLER_FAILED; signed recovery package retained: %s\\n' "$RECOVERY" >&2
 printf 'Recover the exact transaction in native foreground; do not sign a replacement.\\n' >&2
 exit 1
fi
receipt=$(printf 'DEVICE_READINESS_OPERATION_COMPLETE\nOPERATION=%s\nMANIFEST_SHA256=%s\nELAPSED_SECONDS=%s\n' "$OPERATION" "$EXPECTED" "$((SECONDS-START))")
printf '%s\n' "$receipt"
if command -v termux-clipboard-set >/dev/null && printf '%s' "$receipt" | termux-clipboard-set && [[ $(termux-clipboard-get) == "$receipt" ]]; then echo RECEIPT_DELIVERY=CLIPBOARD_VERIFIED; else echo RECEIPT_DELIVERY=MANUAL_REQUIRED; fi
)
