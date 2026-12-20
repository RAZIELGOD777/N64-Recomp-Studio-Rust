# N64 Recomp Studio (Rust)

A desktop app (Rust + egui) that turns N64 games **you own** into native PC programs,
built on [N64Recomp](https://github.com/N64Recomp/N64Recomp) and RT64.
This is the Rust rewrite of [N64-Recomp-Studio](https://github.com/RAZIELGOD777/N64-Recomp-Studio).

**No ROMs or game code are included.** You must supply your own legally dumped ROM.

## Features
- Import a ROM, then run the pipeline step by step or with one click: analyse, recompile (N64Recomp), RSP microcode, build, play
- Recompiling builds in a temporary folder first, so a failed run keeps the last good output; it keeps your own
  `recomp.toml` patches, and stubs a function only when N64Recomp names it as the one that failed
- Decompiler view: disassembly, recompiled C and decompiled C (Ghidra / m2c) side by side
- Optional translation of the generated C to C++17 or to a Rust crate
- **Mods tab**: create a mod for a recompiled game, build it into an `.nrm` file, install it into the PC build
  and play; merge two mods or compile a mod to C (RecompModTool, RecompModMerger, OfflineModRecomp)
- Project history, troubleshooting hints, tool status

## Download
Grab `N64RecompStudio-x86_64.AppImage` from [Releases](../../releases), then:
```sh
chmod +x N64RecompStudio-x86_64.AppImage
./N64RecompStudio-x86_64.AppImage
```
The studio looks for a `Projects/` and `Tools/` folder next to the AppImage
(or set `N64RS_STUDIO_ROOT`).

### Windows
Download `N64-Recomp-Studio-Rust-Windows.zip`, unzip it and run `N64 Recomp Studio.exe`. Keep the folders next to it.
You also need [Python 3.12](https://www.python.org) and [git](https://git-scm.com) in the PATH; to build the PC game also
Visual Studio 2022 Build Tools with "C++ Clang tools", CMake and Ninja.
Tested with Wine (import, splitting, recompiling to C), not yet on a real Windows PC; building the finished PC game on
Windows has not been tested. Please report problems under Issues.

**Bundled in both downloads:** N64Recomp, RSPRecomp, the mod tools (RecompModTool, OfflineModRecomp, RecompModMerger) and m2c, plus the Ghidra scripts and libultra signatures (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
Copies in your own `Tools/` folder take priority.

**You still need** (not bundled):
- A C/C++ toolchain, CMake, Ninja, Python 3 and git, e.g. Arch: `sudo pacman -S clang cmake ninja python git`,
  Debian/Ubuntu: `sudo apt install clang cmake ninja-build python3 python3-venv git`
- For mods: clang and lld (`sudo pacman -S clang lld` / `sudo apt install clang lld`)
- Optional: [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) (for the Ghidra decompiler) and
  Rust/cargo (for the "Rewrite in Rust" step)

In the studio, press **Setup Tools** (installs splat into a Python venv) and **Runtime Base** (fetches and builds the N64ModernRuntime + RT64 runtime used for native builds).

## Making mods
1. Recompile and build a game (Pipeline tab), then open the **Mods** tab.
2. Type a name and press **Create mod**. The studio makes `Projects/<game>/mods/<id>/` with `mod.toml`,
   `src/mod_main.c` and `include/game_funcs.h` (every game function by its studio name).
3. Edit `src/mod_main.c`:
   - `RECOMP_PATCH void func_80001234(void) { ... }` replaces a game function.
   - `RECOMP_HOOK("func_80001234") void my_hook(void) { ... }` runs your code when a game function starts.
4. **Build mod**, then **Install into game**, then **Play**. Installed mods go to the build's `userdata/mods/`.

The same steps work from the command line:
`n64-recomp-studio --mod <create|build|install|remove|to-c|merge> <project_dir> <mod> [mod2]`.

## Build from source
```sh
cargo build --release          # binary in target/release/
./build_appimage.sh            # AppImage in dist/ (needs mksquashfs + an AppImage type-2 runtime)
```

## Licence
GPL-3.0-only — see [LICENSE](LICENSE). N64Recomp, RT64 and other tools keep their own licences.
