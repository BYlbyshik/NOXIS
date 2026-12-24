#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: Android setup must run inside Linux/WSL2."
  exit 2
fi

if grep -qi microsoft /proc/version 2>/dev/null; then
  if ! grep -qiE 'WSL2|microsoft-standard-WSL2' /proc/version 2>/dev/null; then
    echo "WARNING: WSL detected. WSL2 is strongly recommended."
  fi
fi

if ! command -v sudo >/dev/null 2>&1; then
  echo "ERROR: sudo is required to install Android build prerequisites."
  exit 2
fi

echo "[1/5] Installing Ubuntu/WSL host packages..."
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  ant autoconf automake autopoint ccache cmake g++ gcc git lbzip2 \
  libbz2-dev libffi-dev libltdl-dev liblzma-dev libreadline-dev libsqlite3-dev \
  libtool libssl-dev make openjdk-17-jdk patch pkg-config python3 python3-dev \
  python3-pip python3-venv rsync sudo unzip wget zip zlib1g-dev libncurses-dev

echo "[2/5] Installing/verifying Rust toolchain for Android cryptg..."
if [[ ! -x "$HOME/.cargo/bin/rustup" ]]; then
  rustup_init="$(mktemp)"
  trap 'rm -f "$rustup_init"' EXIT
  wget -qO "$rustup_init" https://sh.rustup.rs
  sh "$rustup_init" -y --profile minimal --default-toolchain stable
  rm -f "$rustup_init"
  trap - EXIT
fi
# shellcheck disable=SC1091
source "$HOME/.cargo/env"
rustup toolchain install stable --profile minimal
rustup default stable
rustup target add aarch64-linux-android

VENV="${NOXIS_BUILDOZER_VENV:-$HOME/.venvs/noxis-buildozer-1.6}"
if [[ ! -x "$VENV/bin/python" ]]; then
  python3 -m venv "$VENV"
fi

echo "[3/5] Installing pinned Buildozer toolchain in $VENV..."
"$VENV/bin/python" -m pip install --upgrade "pip>=25,<26" "setuptools>=75" wheel
"$VENV/bin/python" -m pip install "buildozer==1.6.0" "Cython>=0.29,<3.1" virtualenv

JAVA_BIN="$(readlink -f "$(command -v javac)")"
JAVA_HOME_DETECTED="$(dirname "$(dirname "$JAVA_BIN")")"

cat > "$VENV/noxis-env.sh" <<ENVEOF
export NOXIS_BUILDOZER_VENV="$VENV"
# Buildozer 1.6.0 decides whether to pass pip --user by checking VIRTUAL_ENV.
# We invoke the venv binaries directly instead of "source bin/activate", so set
# the marker explicitly or the p4a dependency bootstrap fails inside the venv.
export VIRTUAL_ENV="$VENV"
export JAVA_HOME="$JAVA_HOME_DETECTED"
export PATH="$VENV/bin:\$HOME/.cargo/bin:\$JAVA_HOME/bin:\$PATH"
unset PYTHONHOME
ENVEOF

echo "[4/5] Verifying versions..."
# shellcheck disable=SC1090
source "$VENV/noxis-env.sh"
python --version
buildozer --version
javac -version
rustup --version
rustc --version
cargo --version
rustup target list --installed | grep -Fx aarch64-linux-android >/dev/null || { echo "ERROR: Rust Android target is missing."; exit 2; }

echo "[5/5] Android build host is ready (including cryptg Rust target)."
echo "Next: ./build_android_wsl.sh"
