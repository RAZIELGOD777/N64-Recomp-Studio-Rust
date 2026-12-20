# Third-party tools bundled in the AppImage

The AppImage contains, under `usr/lib/n64-recomp-studio/tools/`:

## N64Recomp / RSPRecomp / RecompModTool / OfflineModRecomp / RecompModMerger — MIT
https://github.com/N64Recomp/N64Recomp — Copyright (c) Mr-Wiseguy and contributors.
Built from upstream with small local changes (see `N64Recomp/studio-changes.patch`
and `N64Recomp/UPSTREAM_COMMIT`). Licence: `N64Recomp/LICENSE`.
Statically includes: fmt (MIT-style), ELFIO (MIT), rabbitizer (MIT), sljit (BSD-2-Clause),
toml++ (MIT) — licences in `N64Recomp/licenses/`.

## m2c — GPL-3.0
https://github.com/matt-kempster/m2c — Copyright (c) matt-kempster and contributors.
Shipped as unmodified Python source (tests removed), licence in `m2c/LICENSE`.
Needs Python 3 on the system.

Tools in your own `Tools/` folder take priority over the bundled copies.

## libultra signatures (n64sym)

`support/sigs/libultra.sig` is the signature database of [n64sym](https://github.com/shygoo/n64sym), MIT, copyright shygoo; its licence is next to it in `LICENSE-n64sym.txt`.
