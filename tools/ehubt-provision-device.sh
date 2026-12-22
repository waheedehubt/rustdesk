#!/usr/bin/env bash
#
# eHubt Support (Android) - one-time per-device provisioning for fully hands-off remote control.
#
# Plug ONE shop device into this computer (USB debugging on), then run:
#     tools/ehubt-provision-device.sh path/to/eHubt-Support.apk [adb-serial]
#
# After this, the device:
#   - starts the host service on boot (no one opens the app)
#   - registers to remote.pkchip.com and appears in the eHubt Remote panel
#   - is screen-viewable AND input-controllable with NO per-boot prompt
#
# No root and no MDM required. See docs/EHUBT-DEPLOYMENT.md for the why and for the
# root / Knox / MDM alternatives.

set -euo pipefail
export LC_ALL=C   # ASCII-only ranges for the validation below

PKG="com.carriez.flutter_hbb"
INPUT_SVC="${PKG}/${PKG}.InputService"

APK="${1:-}"
SERIAL="${2:-}"
ADB=(adb)
[ -n "$SERIAL" ] && ADB=(adb -s "$SERIAL")

if [ -z "$APK" ] || [ ! -f "$APK" ]; then
  echo "usage: $0 path/to/eHubt-Support.apk [adb-serial]" >&2
  exit 1
fi

echo "==> Device:"; "${ADB[@]}" shell getprop ro.product.model

echo "==> 1/6 Install APK"
"${ADB[@]}" install -r "$APK"

echo "==> 2/6 Auto-grant screen capture (PROJECT_MEDIA) - no per-boot MediaProjection dialog"
"${ADB[@]}" shell appops set "$PKG" PROJECT_MEDIA allow

echo "==> 3/6 Allow overlay (SYSTEM_ALERT_WINDOW) - needed for boot-start + floating controls"
"${ADB[@]}" shell appops set "$PKG" SYSTEM_ALERT_WINDOW allow

echo "==> 4/6 Exclude from battery optimization - reliable boot-start"
"${ADB[@]}" shell dumpsys deviceidle whitelist +"$PKG"

echo "==> 5/6 Enable Accessibility (input control) - persists across reboots"
# INPUT_SVC is a fixed constant. EXISTING is read from the device; the accessibility
# list is ':'-separated component names, so validate it against that charset before
# we splice INPUT_SVC in and pass it back to the device shell (no metacharacters).
EXISTING="$("${ADB[@]}" shell settings get secure enabled_accessibility_services | tr -d '\r')"
if [ "$EXISTING" = "null" ] || [ -z "$EXISTING" ]; then
  "${ADB[@]}" shell settings put secure enabled_accessibility_services "$INPUT_SVC"
elif [[ "$EXISTING" == *"$INPUT_SVC"* ]]; then
  : # already enabled
elif [[ "$EXISTING" =~ ^[A-Za-z0-9_./$:]+$ ]]; then
  # Bash [[ =~ ]] anchors match the whole string, so an embedded newline or any
  # other metacharacter is rejected -> safe to pass single-quoted to the shell.
  "${ADB[@]}" shell "settings put secure enabled_accessibility_services '${EXISTING}:${INPUT_SVC}'"
else
  echo "   ! Unexpected enabled_accessibility_services value; not modifying it." >&2
  echo "   ! Turn on the 'eHubt Support' accessibility service manually in Settings." >&2
fi
"${ADB[@]}" shell settings put secure accessibility_enabled 1

echo "==> 6/6 Launch once so the host service starts and the device registers"
"${ADB[@]}" shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true

echo
echo "Done. Within ~15s the device should appear in the eHubt Remote panel under New / unassigned."
echo "Assign it to its shop/sub-group there. Verify it shows 'Ready' with an ID in the app."
echo
echo "Unattended password (connect without an Accept tap on the device) is a panel/server-side"
echo "decision - see section 6 of docs/EHUBT-DEPLOYMENT.md."
