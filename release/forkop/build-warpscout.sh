#!/usr/bin/env bash
set -euo pipefail

PROJECT=$(cd "$(dirname "$0")/../.." && pwd)
TARGET=${1:?target required}
OUTPUT=${2:?output required}
CACHE=${FORKOP_BUILD_CACHE:-$HOME/.cache/sing-box-forkop}

if [ -z "${ZIG:-}" ]; then
  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) HOST=aarch64-macos; SUM=3cc2bab367e185cdfb27501c4b30b1b0653c28d9f73df8dc91488e66ece5fa6b ;;
    Darwin/x86_64) HOST=x86_64-macos; SUM=375b6909fc1495d16fc2c7db9538f707456bfc3373b14ee83fdd3e22b3d43f7f ;;
    Linux/aarch64|Linux/arm64) HOST=aarch64-linux; SUM=958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f ;;
    Linux/x86_64) HOST=x86_64-linux; SUM=02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239 ;;
    *) echo "Set ZIG to a Zig 0.15.2 compiler on this build host" >&2; exit 1 ;;
  esac
  ZIG="$CACHE/zig-$HOST-0.15.2/zig"
  if [ ! -x "$ZIG" ]; then
    mkdir -p "$CACHE"
    WORK=$(mktemp -d "$CACHE/zig-download.XXXXXX")
    trap 'rm -rf "$WORK"' EXIT
    curl --fail --location --retry 3 "https://ziglang.org/download/0.15.2/zig-$HOST-0.15.2.tar.xz" -o "$WORK/zig.tar.xz"
    ACTUAL=$(shasum -a 256 "$WORK/zig.tar.xz" | cut -d' ' -f1)
    [ "$ACTUAL" = "$SUM" ] || { echo "Zig checksum mismatch" >&2; exit 1; }
    if command -v xz >/dev/null 2>&1 || [ "$(uname -s)" = Darwin ]; then
      tar -xf "$WORK/zig.tar.xz" -C "$WORK"
    else
      python3 - "$WORK/zig.tar.xz" "$WORK" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1]) as archive:
    options = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
    archive.extractall(sys.argv[2], **options)
PY
    fi
    mv "$WORK/zig-$HOST-0.15.2" "$CACHE/"
  fi
fi

EXTRA=()
case "$TARGET" in
  amd64) TRIPLE=x86_64-linux-musl ;;
  386) TRIPLE=x86-linux-musl ;;
  386-softfloat) TRIPLE=x86-linux-musl; EXTRA=(-mcpu=i386 -msoft-float) ;;
  arm64) TRIPLE=aarch64-linux-musl ;;
  armv7) TRIPLE=arm-linux-musleabi; EXTRA=(-mcpu=cortex_a7) ;;
  armv6) TRIPLE=arm-linux-musleabi; EXTRA=(-mcpu=arm1176jzf_s) ;;
  armv5) TRIPLE=arm-linux-musleabi; EXTRA=(-mcpu=arm926ej_s) ;;
  mipsle|mipsle-mips32) TRIPLE=mipsel-linux-musleabi; EXTRA=(-msoft-float) ;;
  mips) TRIPLE=mips-linux-musleabi; EXTRA=(-msoft-float) ;;
  mips64le) TRIPLE=mips64el-linux-muslabi64 ;;
  mips64) TRIPLE=mips64-linux-muslabi64 ;;
  riscv64) TRIPLE=riscv64-linux-musl ;;
  loong64) TRIPLE=loongarch64-linux-musl ;;
  *) echo "Unknown WARP scanner target: $TARGET" >&2; exit 1 ;;
esac
mkdir -p "$(dirname "$OUTPUT")"
cd "$PROJECT/common/warpscout/engine"
"$ZIG" cc -target "$TRIPLE" ${EXTRA[@]+"${EXTRA[@]}"} -std=c11 -D_GNU_SOURCE -Os \
  -Wall -Wextra -Wno-unused-parameter -ffunction-sections -fdata-sections \
  -fno-asynchronous-unwind-tables -static -s -Wl,--gc-sections \
  -o "$OUTPUT" src/main.c src/wgcrypto.c src/wg.c src/netpkt.c src/json.c vendor/monocypher.c
