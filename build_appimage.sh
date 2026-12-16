#!/usr/bin/env bash
# Builds dist/N64RecompStudio-x86_64.AppImage from the release binary (cargo build --release).
# Needs mksquashfs and an AppImage type-2 runtime (APPIMAGE_RUNTIME, default ~/.local/share/appimage-maker/runtime-x86_64).
# The AppImage finds its studio folder (Projects/, Tools/) next to itself, else in ~/N64 Recomp Studio,
# or wherever N64RS_STUDIO_ROOT points.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_NAME="N64RecompStudio"
APP_ID="n64-recomp-studio"
BUILD_DIR="$ROOT_DIR/build_appimage"
APPDIR="$BUILD_DIR/${APP_NAME}.AppDir"
DIST_DIR="$ROOT_DIR/dist"
OUT_APPIMAGE="$DIST_DIR/${APP_NAME}-x86_64.AppImage"
BIN_PATH="$ROOT_DIR/target/release/n64-recomp-studio"
ICON="$ROOT_DIR/icon.png"; [ -f "$ICON" ] || ICON="$ROOT_DIR/../icon.png"

RUNTIME_BIN="${APPIMAGE_RUNTIME:-$HOME/.local/share/appimage-maker/runtime-x86_64}"
[[ -f "$RUNTIME_BIN" ]] || { echo "ERROR: AppImage type-2 runtime not found at $RUNTIME_BIN" >&2; exit 1; }
command -v mksquashfs >/dev/null 2>&1 || { echo "ERROR: mksquashfs is required." >&2; exit 1; }

echo "[1/4] Building the release binary..."
(cd "$ROOT_DIR" && cargo build --release)

echo "[2/4] Preparing the AppDir..."
rm -rf "$BUILD_DIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/icons/hicolor/512x512/apps" "$DIST_DIR"
cp "$BIN_PATH" "$APPDIR/usr/bin/$APP_ID"
chmod +x "$APPDIR/usr/bin/$APP_ID"
cp "$ICON" "$APPDIR/${APP_ID}.png"
cp "$ICON" "$APPDIR/usr/share/icons/hicolor/512x512/apps/${APP_ID}.png"
ln -sf "${APP_ID}.png" "$APPDIR/.DirIcon"

echo "[3/4] Writing the .desktop entry and AppRun..."
cat > "$APPDIR/${APP_ID}.desktop" << 'DESK'
[Desktop Entry]
Type=Application
Name=N64 Recomp Studio
GenericName=N64 Recompilation Studio
Comment=Turn N64 ROMs into decompiled C and native PC builds
Exec=AppRun %F
Icon=n64-recomp-studio
Categories=Development;
Terminal=false
StartupNotify=true
DESK
if command -v desktop-file-validate >/dev/null 2>&1; then desktop-file-validate "$APPDIR/${APP_ID}.desktop"; fi

cat > "$APPDIR/AppRun" << 'RUN'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "${0}")")"
exec "$HERE/usr/bin/n64-recomp-studio" "$@"
RUN
chmod +x "$APPDIR/AppRun"

echo "[4/4] Packing the AppImage..."
SQUASHFS_IMG="$BUILD_DIR/${APP_NAME}.squashfs"
mksquashfs "$APPDIR" "$SQUASHFS_IMG" -root-owned -noappend -comp zstd -quiet
# Write to a temp file and rename, so this works even while the AppImage is running.
cat "$RUNTIME_BIN" "$SQUASHFS_IMG" > "$OUT_APPIMAGE.tmp"
chmod +x "$OUT_APPIMAGE.tmp"
mv -f "$OUT_APPIMAGE.tmp" "$OUT_APPIMAGE"
ls -lh "$OUT_APPIMAGE"
