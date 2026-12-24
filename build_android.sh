#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

MODE="${1:-debug}"
case "$MODE" in
  debug|release) ;;
  clean)
    command -v buildozer >/dev/null 2>&1 || { echo "Buildozer is not on PATH."; exit 2; }
    buildozer android clean
    exit 0
    ;;
  *) echo "Usage: $0 [debug|release|clean]"; exit 2 ;;
esac

command -v buildozer >/dev/null 2>&1 || {
  echo "ERROR: Buildozer is not installed in this shell."
  echo "Run ./setup_android_wsl.sh first, then source the generated environment or use ./build_android_wsl.sh."
  exit 2
}

# v0.5.1 build profile: KGStudio namespace + unrestricted chooser + durable Telegram media.
# When this hotfix is copied over an older vendor build, keep only the current
# KGStudio Java namespace and refresh p4a caches that embed package identity.
# Heavy Python/NDK/OpenSSL recipe caches are intentionally preserved.
if [[ -d android/java/com ]]; then
  while IFS= read -r -d '' stale_vendor; do
    rm -rf -- "$stale_vendor"
  done < <(find android/java/com -mindepth 1 -maxdepth 1 -type d ! -name 'kgstudio' -print0 2>/dev/null || true)
fi
PROFILE_VALUE="kgstudio-noxis|stock-p4a-activity-bridge|filechooser-media-downloads|remote-ai-only|packaging-memory-v6|persistent-ai-streaming-v7|model-bundle-autodetect-v8|cryptg-rust-arm64-v1|v10"
PROFILE_FILE=".buildozer/noxis-android-profile.txt"
PROFILE_OLD=""
[[ -f "$PROFILE_FILE" ]] && PROFILE_OLD="$(cat "$PROFILE_FILE" 2>/dev/null || true)"
if [[ "$PROFILE_OLD" != "$PROFILE_VALUE" && -d .buildozer/android/platform ]]; then
  echo "Android package/runtime profile changed; refreshing app-facing p4a caches..."
  while IFS= read -r -d '' storage; do
    rm -rf -- \
      "$storage/dists/noxis" \
      "$storage/build/python-installs/noxis" \
      "$storage/build/javaclasses/noxis" \
      "$storage/build/aars/noxis" \
      "$storage/build/libs_collections/noxis" \
      "$storage/build/other_builds/android"
  done < <(find .buildozer/android/platform -maxdepth 1 -type d -name 'build-*' -print0 2>/dev/null || true)
fi

# Keep buildozer.spec in sync with the current NØXIS Android profile.
# This makes v0.5.2 source overlays self-healing when copied over an older full tree.
python3 tools/apply_v052_build_config.py

# v0.6.10: AI stays remote-only; Telegram crypto uses native cryptg on arm64.
command -v rustup >/dev/null 2>&1 || { echo "ERROR: rustup is required for Android cryptg. Run ./setup_android_wsl.sh."; exit 2; }
command -v cargo >/dev/null 2>&1 || { echo "ERROR: cargo is required for Android cryptg. Run ./setup_android_wsl.sh."; exit 2; }
if ! rustup target list --installed | grep -Fxq aarch64-linux-android; then
  echo "Installing Rust target aarch64-linux-android for cryptg..."
  rustup target add aarch64-linux-android
fi

python3 tools/preflight_build.py --mode android

# p4a v2026.05.09 can leave a half-created per-recipe build/venv after an
# interrupted build.  Recreate only those transient venvs; keep downloaded
# SDK/NDK/toolchains and compiled recipe caches intact.
if [[ -d .buildozer/android/platform ]]; then
  mapfile -d '' stale_venvs < <(find .buildozer/android/platform -type d -path '*/build/venv' -print0 2>/dev/null || true)
  for stale_venv in "${stale_venvs[@]:-}"; do
    [[ -n "$stale_venv" ]] || continue
    echo "Removing stale p4a build venv: $stale_venv"
    rm -rf -- "$stale_venv"
  done
fi

# Avoid copying a stale APK/AAB left by an earlier mode/build.
mkdir -p bin
rm -f bin/*.apk bin/*.aab 2>/dev/null || true
rm -rf dist_android

echo "Building NØXIS Android ($MODE)..."
build_rc=0
if [[ "$MODE" == "debug" ]]; then
  buildozer android debug || build_rc=$?
else
  buildozer android release || build_rc=$?
fi

if [[ "$build_rc" -ne 0 ]]; then
  # Buildozer/p4a sometimes hides the nested AGP exception behind
  # PackageAndroidArtifact$IncrementalSplitterRunnable. Collect a focused
  # Gradle stacktrace automatically so a future packaging failure is actionable
  # without asking the user to rerun commands manually.
  mkdir -p dist_android
  diag="$(pwd)/dist_android/gradle-package-failure.log"
  dist_dir=""
  for candidate in .buildozer/android/platform/build-*/dists/noxis; do
    if [[ -x "$candidate/gradlew" ]]; then
      dist_dir="$candidate"
      break
    fi
  done
  if [[ -n "$dist_dir" ]]; then
    task="assembleDebug"
    [[ "$MODE" == "release" ]] && task="assembleRelease"
    echo "Build failed; collecting Gradle stacktrace in $diag ..."
    (
      cd "$dist_dir"
      ./gradlew "$task" --stacktrace --info --no-daemon
    ) >"$diag" 2>&1 || true
    echo "Gradle diagnostic: $diag"
  fi
  exit "$build_rc"
fi

mkdir -p dist_android
found=0
while IFS= read -r -d '' artifact; do
  found=1
  cp -f "$artifact" dist_android/
  base="$(basename "$artifact")"
  (cd dist_android && sha256sum "$base" > "$base.sha256")
  echo "Artifact: dist_android/$base"
done < <(find bin -maxdepth 1 -type f \( -name '*.apk' -o -name '*.aab' \) -print0 2>/dev/null)

if [[ "$found" -ne 1 ]]; then
  echo "ERROR: Buildozer finished but no APK/AAB was found in bin/."
  exit 3
fi

mkdir -p "$(dirname "$PROFILE_FILE")"
printf '%s\n' "$PROFILE_VALUE" > "$PROFILE_FILE"
