#!/usr/bin/env bash
set -euo pipefail

ORIGINAL_ROOT="$(cd "$(dirname "$0")" && pwd -P)"
SETUP="$ORIGINAL_ROOT/setup_android_wsl.sh"
MODE="${1:-debug}"

VENV="${NOXIS_BUILDOZER_VENV:-$HOME/.venvs/noxis-buildozer-1.6}"
need_setup=0
[[ -x "$VENV/bin/buildozer" ]] || need_setup=1
for cmd in javac git cmake make rustup rustc cargo rsync; do
  command -v "$cmd" >/dev/null 2>&1 || need_setup=1
done
if [[ "$need_setup" -eq 1 ]]; then
  "$SETUP"
fi
if [[ ! -f "$VENV/noxis-env.sh" ]]; then
  echo "ERROR: $VENV/noxis-env.sh is missing. Re-run setup_android_wsl.sh."
  exit 2
fi
# shellcheck disable=SC1090
source "$VENV/noxis-env.sh"

# Older generated noxis-env.sh files did not export VIRTUAL_ENV. Buildozer
# 1.6.0 checks this variable before bootstrapping python-for-android host deps:
# without it Buildozer adds pip --user while running the venv Python, and pip
# aborts with "User site-packages are not visible in this virtualenv".
# Enforce it here as well so existing installations are repaired automatically
# without deleting/recreating the toolchain venv.
export NOXIS_BUILDOZER_VENV="$VENV"
export VIRTUAL_ENV="$VENV"
export PATH="$VENV/bin:$HOME/.cargo/bin:${JAVA_HOME:+$JAVA_HOME/bin:}$PATH"
unset PYTHONHOME

if ! rustup target list --installed | grep -Fxq aarch64-linux-android; then
  echo "Rust Android target missing; installing aarch64-linux-android..."
  rustup target add aarch64-linux-android
fi

free_kb="$(df -Pk "$HOME" | awk 'NR==2 {print $4}')"
free_gb=$((free_kb / 1024 / 1024))
if (( free_gb < 12 )); then
  echo "ERROR: only ${free_gb} GiB free in WSL. Free at least 12 GiB (20+ GiB recommended) before the first Android build."
  exit 2
elif (( free_gb < 20 )); then
  echo "WARNING: ${free_gb} GiB free in WSL. The first SDK/NDK build may need more space; 20+ GiB is recommended."
fi

# Buildozer/Gradle/NDK are much more reliable and faster on the WSL ext4
# filesystem than under /mnt/c or /mnt/d (NTFS/DrvFS). Copy source automatically.
if [[ "$ORIGINAL_ROOT" == /mnt/* ]]; then
  SAFE_NAME="$(basename "$ORIGINAL_ROOT" | tr -c 'A-Za-z0-9._-' '_')"
  WORK_ROOT="${NOXIS_ANDROID_WORKDIR:-$HOME/.cache/noxis-android-build/$SAFE_NAME}"
  mkdir -p "$WORK_ROOT"
  echo "Syncing project from Windows filesystem to $WORK_ROOT ..."
  rsync -a --delete \
    --exclude '.git/' \
    --exclude '.buildozer/' \
    --exclude '.build-venv/' \
    --exclude '.android-build-venv/' \
    --exclude '.build-cache/' \
    --exclude 'bin/' \
    --exclude 'dist/' \
    --exclude 'release-build/' \
    --exclude 'tools/ffmpeg.exe' \
    --exclude 'tools/ffprobe.exe' \
    --exclude 'dist_android/' \
    --exclude '__pycache__/' \
    "$ORIGINAL_ROOT/" "$WORK_ROOT/"
else
  WORK_ROOT="$ORIGINAL_ROOT"
fi

cd "$WORK_ROOT"
build_rc=0
./build_android.sh "$MODE" || build_rc=$?

mkdir -p "$ORIGINAL_ROOT/dist_android"
if [[ "$WORK_ROOT" != "$ORIGINAL_ROOT" ]] && compgen -G "$WORK_ROOT/dist_android/*" >/dev/null; then
  cp -f "$WORK_ROOT"/dist_android/* "$ORIGINAL_ROOT/dist_android/"
fi

if [[ "$build_rc" -ne 0 ]]; then
  echo ""
  echo "Build failed. Any generated diagnostics were copied to: $ORIGINAL_ROOT/dist_android"
  exit "$build_rc"
fi

echo ""
echo "Build complete. Artifacts copied to: $ORIGINAL_ROOT/dist_android"
