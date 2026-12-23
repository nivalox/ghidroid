#!/usr/bin/env bash
# Build and install Ghidroid (Termux or desktop Linux).
set -e
cd "$(dirname "$0")"
if [ -n "$TERMUX_VERSION" ]; then
  pkg install -y clang make zlib
fi
# Each compile job can need several hundred MB, so keep parallelism modest.
JOBS=${JOBS:-2}
make -j"$JOBS"
make install
echo "Done. Run: ghidroid /path/to/libfoo.so"
