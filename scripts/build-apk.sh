#!/bin/sh
set -eu

PKG_NAME="luci-app-guardlab"
PKG_VERSION="${PKG_VERSION:-2.0.0}"
PKG_RELEASE="${PKG_RELEASE:-1}"
PKG_ARCH="${PKG_ARCH:-x86_64}"
PKG_DESC="OpenWrt 25.12 dual-layer WAN firewall and Nginx reverse-proxy guard"
PKG_LICENSE="MIT"
PKG_DEPENDS="luci-base rpcd-mod-ucode ca-bundle nginx"

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$REPO_ROOT/build"
STAGE_DIR="$BUILD_DIR/apk-stage"
OUT_APK="$BUILD_DIR/${PKG_NAME}_${PKG_VERSION}-r${PKG_RELEASE}_${PKG_ARCH}.apk"

echo "[1/4] Preparing clean staging tree..."
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/usr/bin"
cp -R "$REPO_ROOT/rootfs/." "$STAGE_DIR/"

echo "[2/4] Cross-compiling guardlab-ctl (linux/amd64)..."
(
    cd "$REPO_ROOT/go"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
        go build -trimpath -ldflags="-s -w" -o "$STAGE_DIR/usr/bin/guardlab-ctl" ./cmd/guardlab-ctl
)

chmod 755 \
    "$STAGE_DIR/etc/init.d/guardlab" \
    "$STAGE_DIR/etc/hotplug.d/iface/96-guardlab" \
    "$STAGE_DIR/etc/uci-defaults/99-guardlab-init" \
    "$STAGE_DIR/usr/bin/guardlab-ctl"
chmod 644 \
    "$STAGE_DIR/etc/config/guardlab" \
    "$STAGE_DIR/lib/upgrade/keep.d/luci-app-guardlab" \
    "$STAGE_DIR/usr/share/rpcd/ucode/luci.guardlab" \
    "$STAGE_DIR/usr/share/luci/menu.d/luci-app-guardlab.json" \
    "$STAGE_DIR/usr/share/rpcd/acl.d/luci-app-guardlab.json" \
    "$STAGE_DIR/www/luci-static/resources/view/guardlab/main.js" \
    "$STAGE_DIR/www/luci-static/resources/guardlab"/*.js

echo "[3/4] Running syntax checks..."
sh -n "$STAGE_DIR/etc/init.d/guardlab"
sh -n "$STAGE_DIR/etc/hotplug.d/iface/96-guardlab"
sh -n "$STAGE_DIR/etc/uci-defaults/99-guardlab-init"
if command -v node >/dev/null 2>&1; then
    for js_file in "$STAGE_DIR/www/luci-static/resources/view/guardlab/main.js" "$STAGE_DIR/www/luci-static/resources/guardlab"/*.js; do
        node --check "$js_file"
    done
fi

echo "[4/4] Packaging APK..."
rm -f "$OUT_APK"
go run "$SCRIPT_DIR/mkapk.go" \
    -stage "$STAGE_DIR" \
    -out "$OUT_APK" \
    -name "$PKG_NAME" \
    -version "${PKG_VERSION}-r${PKG_RELEASE}" \
    -arch "$PKG_ARCH" \
    -desc "$PKG_DESC" \
    -license "$PKG_LICENSE" \
    -depends "$PKG_DEPENDS"

echo "Done: $OUT_APK"
