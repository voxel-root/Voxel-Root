#!/usr/bin/env bash
# Build lantern-3s for Meta Quest 3S (panther), Horizon OS 4183210031400610.
# Requires Android NDK r27+ (API 34 clang).
set -euo pipefail
cd "$(dirname "$0")"

NDK="${ANDROID_NDK_ROOT:-${ANDROID_NDK_HOME:-}}"
if [ -z "$NDK" ]; then
    for d in "$HOME/android-ndk-r27c" "$HOME/work/android-ndk-r27c" \
             "/opt/android-ndk-r27c" "/opt/android-ndk"; do
        if [ -d "$d" ]; then NDK="$d"; break; fi
    done
fi
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
    echo "Android NDK not found. Set ANDROID_NDK_ROOT to an NDK r27+ directory." >&2
    exit 1
fi

HOST="${HOST:-linux-x86_64}"
CC="$NDK/toolchains/llvm/prebuilt/$HOST/bin/aarch64-linux-android34-clang"
if [ ! -x "$CC" ]; then
    echo "missing $CC" >&2
    exit 1
fi

"$CC" -static -O2 -Wall -pthread -o lantern-3s panther.c
echo "built: lantern-3s ($(du -h lantern-3s | cut -f1))"
