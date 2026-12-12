#!/usr/bin/env bash
# Only run in an ephemeral CI emulator.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" == 1 ]]
pkg=com.amurcanov.tgwsproxy
abis=$(adb shell getprop ro.product.cpu.abilist)
echo "API=$(adb shell getprop ro.build.version.sdk) ABIs=$abis"
[[ "$abis" == *arm64-v8a* ]] || { echo "::error::Image lacks ARM64 support"; exit 1; }
export PATH="$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -1):$PATH"
check_install() {
  local file=$1 expected actual
  expected=$(aapt dump badging "$file" | sed -n "s/^package: .*versionCode='\([0-9]*\)'.*/\1/p") || return 1
  [[ -n "$expected" ]] || return 1
  echo "Installing $file code=$expected"
  adb logcat -c
  if ! adb install --no-streaming -r "$file"; then
    adb logcat -d | grep -Ei "PackageManager|PackageInstaller|INSTALL_FAILED|$pkg" | tail -40 || true
    return 1
  fi
  actual=$(adb shell dumpsys package "$pkg" | tr -d '\r' | grep -E 'versionCode=|versionName=|primaryCpuAbi=|firstInstallTime=|lastUpdateTime=')
  echo "$actual"
  grep -q "versionCode=$expected " <<<"$actual"
}
failed=0
for variant in v8a-minsdk24 universal clean; do
  echo "CASE $variant"
  adb uninstall "$pkg" >/dev/null 2>&1 || true
  if [[ "$variant" != clean ]]; then
    check_install previous/*-v8a-minsdk24.apk || { failed=1; continue; }
  else
    variant=v8a-minsdk24
  fi
  check_install candidate/*-"$variant".apk || { failed=1; continue; }
  adb shell am start -W -n "$pkg/.MainActivity"
  sleep 3
  if ! adb shell pidof "$pkg"; then
    adb logcat -d -b crash | tail -50
    failed=1
  fi
done
exit "$failed"
