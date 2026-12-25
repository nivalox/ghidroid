# Ghidroid

Ghidra's C++ decompiler and SLEIGH engine, running natively in Termux, with an
interactive shell for Android `.so` files. No Java needed.

## Install (Termux)

    pkg install -y git
    git clone https://github.com/nivalox/ghidroid
    cd ghidroid
    bash build.sh --simplified     # progress bar; drop the flag for full output

Clone inside `$HOME`, not `/sdcard` (which cannot run programs). Use `JOBS=1 bash build.sh`
if Android kills the compiler for using too much memory.

To update:

    cd ~/ghidroid && git pull && bash build.sh --simplified

## Speed

Build and export both use every core that free memory allows. Override with
`JOBS=4 bash build.sh` or, inside ghidroid, `set jobs 4` (`set jobs auto` to reset), or `ghidroid lib.so -j 4` for one run.
After editing code, just rerun `bash build.sh`: only changed files are recompiled.
Avoid `make clean`, which forces a full rebuild.

## Use

    ghidroid                      # menu
    ghidroid libfoo.so
    ghidroid libfoo.so -c export  # one-shot
    unzip app.apk 'lib/arm64-v8a/*' -d app   # get libs out of an APK

Pick a menu number or type a command (`help` lists them).

### Output folder

Files go to `~/ghidroid-out/<library>/`. To change it (run `termux-setup-storage` first):

    set outdir /storage/emulated/0/Ghidroid

The setting is remembered. `save <func>` writes one function, `> name` saves any
command's output, and a name containing `/` is used as a path.

### Export

    export              # .txt and .zip
    export txt
    export zip

The zip holds one `.c` file per function plus `functions.txt`, `imports.txt` and
`strings.txt`. Ctrl-C cancels and keeps what was done. A function that takes over 20 s, or crashes
the decompiler, is skipped and written as disassembly (`set timeout 60` to wait longer).

Colors: `set color off`, `--no-color` or `NO_COLOR=1`.

### Detail mode

Add `--detail` to any command (`d foo --detail`, `export --detail`), start with
`ghidroid --detail`, or keep it on with `set detail on` (menu 13).

- `d`, `save`, `export`: address, size, callers, calls, strings, C code and disassembly with bytes
- `s`: instruction bytes and p-code
- `export`: a line per function (time, size, zip size), zip totals and the 10 slowest
- `info`: segments, dependencies, build id, CRC32, load times

## What works

- arm64-v8a, armeabi-v7a, x86, x86_64
- Symbols, demangled C++ names, PLT and relocations (incl. RELR and Android packed)
- Function starts from unwind tables in stripped libraries
- JNI: `env` typed so calls show as `NewStringUTF` etc.; `RegisterNatives` tables detected
- Image base 0x100000, the same as desktop Ghidra

## Not included

Ghidra's Java side: GUI, project database, auto-analyzers, scripts, DEX/APK loading,
debugger. Renames and prototypes last only for the current session.

## License

Decompiler and processor files are from Ghidra (Apache 2.0, see LICENSE and NOTICE).
Ghidroid is an independent port, not affiliated with the NSA or the Ghidra project.
