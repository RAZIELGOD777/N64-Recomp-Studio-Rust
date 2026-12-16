# N64 Recomp Studio (Rust)

A desktop app (Rust + egui) that turns N64 games **you own** into native PC programs,
built on [N64Recomp](https://github.com/N64Recomp/N64Recomp) and RT64.
This is the Rust rewrite of [N64-Recomp-Studio](https://github.com/RAZIELGOD777/N64-Recomp-Studio).

**No ROMs or game code are included.** You must supply your own legally dumped ROM.

## Features
- Import a ROM, then run the pipeline step by step or with one click: analyse, recompile (N64Recomp), RSP microcode, build, play
- Decompiler view: disassembly, recompiled C and decompiled C (Ghidra / m2c) side by side
- Optional translation of the generated C to C++17 or to a Rust crate
- Project history, troubleshooting hints, tool status

## Download
Grab `N64RecompStudio-x86_64.AppImage` from [Releases](../../releases), then:
```sh
chmod +x N64RecompStudio-x86_64.AppImage
./N64RecompStudio-x86_64.AppImage
```
The studio looks for a `Projects/` and `Tools/` folder next to the AppImage
(or set `N64RS_STUDIO_ROOT`). External tools (N64Recomp, RT64, Ghidra, m2c, a C/C++ toolchain)
are not bundled.

## Build from source
```sh
cargo build --release          # binary in target/release/
./build_appimage.sh            # AppImage in dist/ (needs mksquashfs + an AppImage type-2 runtime)
```

## Licence
GPL-3.0-only — see [LICENSE](LICENSE). N64Recomp, RT64 and other tools keep their own licences.
