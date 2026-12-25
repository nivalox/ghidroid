#!/usr/bin/env bash
# Build and install Ghidroid (Termux or desktop Linux).
#   bash build.sh              full compiler output
#   bash build.sh --simplified progress bar only (details in build.log)
set -e
cd "$(dirname "$0")"

SIMPLE=
for arg in "$@"; do
  case "$arg" in
    --simplified|-s) SIMPLE=1 ;;
    --detail) SIMPLE= ;;  # full output, the default
    *) echo "usage: bash build.sh [--simplified|--detail]"; exit 1 ;;
  esac
done

if [ -t 1 ] && [ -z "$NO_COLOR" ]; then
  C=$'\e[1;36m' G=$'\e[32m' R=$'\e[1;31m' D=$'\e[90m' Y=$'\e[33m' N=$'\e[0m'
else
  C= G= R= D= Y= N=
fi
say() { printf '%s==>%s %s\n' "$C" "$N" "$1"; }

printf '\n%s  GHIDROID%s %sbuild%s\n\n' "$C" "$N" "$D" "$N"
# One compile job per core, as far as free memory allows (about 500 MB each).
if [ -z "$JOBS" ]; then
  JOBS=$(nproc 2>/dev/null || echo 2)
  avail=$(awk '/^MemAvailable:/ {print int($2 / 512000)}' /proc/meminfo 2>/dev/null)
  if [ -n "$avail" ] && [ "$avail" -lt "$JOBS" ]; then JOBS=$avail; fi
  [ "$JOBS" -ge 1 ] || JOBS=1
fi
# True if Android or the kernel killed a compiler, which fewer jobs can fix
killed() { grep -qiE 'killed|out of memory|cannot allocate' "$LOG"; }
LOG=build.log
: > "$LOG"

if [ -z "$SIMPLE" ]; then
  if [ -n "$TERMUX_VERSION" ]; then say "installing packages"; pkg install -y clang make zlib; fi
  say "compiling with $JOBS jobs"
  set +e
  make -j"$JOBS" 2>&1 | tee "$LOG"
  status=${PIPESTATUS[0]}
  set -e
  if [ "$status" != 0 ]; then
    [ "$JOBS" -gt 1 ] && killed || exit "$status"
    say "out of memory, continuing with 1 job"; make -j1
  fi
  say "installing"; make install
  printf '\n%sDone.%s Run: %sghidroid%s\n' "$G" "$N" "$Y" "$N"
  exit 0
fi

done_steps=0 total=1 label=starting start=$SECONDS
bar() {
  local width=20 cols pct fill a= b= i t
  cols=$(tput cols 2>/dev/null || echo 80)
  [ "$cols" -lt 54 ] && width=10
  pct=$((100 * done_steps / total)); [ "$pct" -gt 100 ] && pct=100
  [ "$pct" -lt 0 ] && pct=0
  fill=$((width * pct / 100))
  for ((i = 0; i < width; i++)); do if ((i < fill)); then a+=█; else b+=░; fi; done
  t=$((SECONDS - start))
  printf '\r\e[K%s%s%s%s%s %3d%% %s%d:%02d %.18s%s' \
    "$G" "$a" "$D" "$b" "$N" "$pct" "$D" $((t / 60)) $((t % 60)) "$label" "$N"
}
failed() {
  printf '\n%sBuild failed.%s Last lines of %s:\n' "$R" "$N" "$LOG"
  tail -n 15 "$LOG"
  exit 1
}

# Count pending steps: packages, every compile/link/spec, install
extra=1
[ -n "$TERMUX_VERSION" ] && extra=2
if [ -n "$TERMUX_VERSION" ]; then
  total=200 label="packages"; bar
  pkg install -y clang make zlib >>"$LOG" 2>&1 || failed
fi
pending=$(make -n SIMPLE=1 2>/dev/null | grep -c '@@STEP') || true
total=$((pending + extra))
done_steps=$((extra - 1))
label="compiling"; bar

rc=1
while true; do
  status=0
  IFS= read -r -t 1 line || status=$?
  if [ "$status" -eq 0 ]; then
    case "$line" in
      "@@STEP "*) done_steps=$((done_steps + 1)); label=${line#@@STEP } ;;
      "@@RC "*) rc=${line#@@RC } ;;
      *) printf '%s\n' "$line" >>"$LOG" ;;
    esac
  elif [ "$status" -le 128 ]; then
    break  # end of output
  fi
  # markers are printed when a step starts, so the last one is not finished yet
  done_steps=$((done_steps - 1)); bar; done_steps=$((done_steps + 1))
done < <(make SIMPLE=1 -j"$JOBS" 2>&1; echo "@@RC $?")
if [ "$rc" != 0 ] && [ "$JOBS" -gt 1 ] && killed; then
  label="retrying x1"; bar
  make SIMPLE=1 -j1 >>"$LOG" 2>&1 && rc=0
fi
[ "$rc" = 0 ] || failed

label="installing"; bar
make SIMPLE=1 install >>"$LOG" 2>&1 || failed
done_steps=$total label="done"; bar
printf '\n\n%sDone.%s Run: %sghidroid%s\n' "$G" "$N" "$Y" "$N"
