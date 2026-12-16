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
(or set `N64RS_STUDIO_ROOT`).

**Bundled in the AppImage:** N64Recomp + RSPRecomp and m2c (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
Copies in your own `Tools/` folder take priority.

**You still need** (not bundled):
- A C/C++ toolchain, CMake, Ninja, Python 3 and git, e.g. Arch: `sudo pacman -S clang cmake ninja python git`,
  Debian/Ubuntu: `sudo apt install clang cmake ninja-build python3 python3-venv git`
- Optional: [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) (for the Ghidra decompiler) and
  Rust/cargo (for the "Rewrite in Rust" step)

In the studio, press **Setup Tools** (installs splat into a Python venv) and **Runtime Base** (fetches and builds the N64ModernRuntime + RT64 runtime used for native builds).

## Build from source
```sh
cargo build --release          # binary in target/release/
./build_appimage.sh            # AppImage in dist/ (needs mksquashfs + an AppImage type-2 runtime)
```

## Licence
GPL-3.0-only — see [LICENSE](LICENSE). N64Recomp, RT64 and other tools keep their own licences.
