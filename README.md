# Ghidroid

Ghidra's C++ decompiler and SLEIGH engine, running natively in Termux, with an
interactive shell for Android `.so` files. No Java needed.

## Install (Termux)

    pkg install -y git
    git clone https://github.com/nivalox/ghidroid
    cd ghidroid
    bash build.sh

Clone inside `$HOME`, not `/sdcard` (which cannot run programs). Use `JOBS=1 bash build.sh`
if Android kills the compiler for using too much memory.

To update:

    cd ~/ghidroid && git pull && make clean && bash build.sh

## Use

    unzip app.apk 'lib/arm64-v8a/*' -d app
    ghidroid app/lib/arm64-v8a/libfoo.so
    ghidroid libfoo.so -c "d JNI_OnLoad"      # one-shot

Type `help` inside the shell. Typical flow: `info`, `jni`, `d <name>`,
`strings key`, `xrefs str:key`, `export all.c`.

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
