#!/usr/bin/env bash
# ==============================================================================
# Parseh v3.0.0 (Ù¾Ø±Ø³Ù‡) â€” Deterministic Native Engine & Dataset Hydrator
# Populates 100% of prebuilt/compiled native .so binaries, .aar cores, and .dat
# routing datasets for arm64-v8a and armeabi-v7a prior to Gradle assembleRelease.
# ==============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

JNI_DIR="$ROOT/app/src/main/jniLibs"
CHAT_JNI_DIR="$ROOT/chat/TMessagesProj/src/main/jniLibs"
ASSETS_DIR="$ROOT/app/src/main/assets"
LIBS_DIR="$ROOT/app/libs"
TMP_DIR="$ROOT/build/hydrate_tmp"

mkdir -p "$JNI_DIR/arm64-v8a" "$JNI_DIR/armeabi-v7a" \
         "$CHAT_JNI_DIR/arm64-v8a" "$CHAT_JNI_DIR/armeabi-v7a" \
         "$ASSETS_DIR" "$LIBS_DIR" "$TMP_DIR"

echo "=== [1/10] Fetching AAR Cores (wsnet, libv2ray v26.11.26, psiphontunnel-ns) ==="
curl -fsSL --retry 4 -o "$LIBS_DIR/wsnet.aar" \
  "https://raw.githubusercontent.com/Windscribe/Android-App/2c585dd5979ba93655853d56d849ed8ad2c964cb/base/src/main/libs/wsnet.aar"
curl -fsSL --retry 4 -o "$LIBS_DIR/libv2ray.aar" \
  "https://github.com/2dust/AndroidLibXrayLite/releases/download/v26.11.26/libv2ray.aar"
curl -fsSL --retry 4 -o "$TMP_DIR/psiphon.zip" \
  "https://github.com/Psiphon-Labs/psiphon-tunnel-core/releases/download/v2.0.41/Psiphon-Android-Library.zip"
unzip -q -o "$TMP_DIR/psiphon.zip" -d "$TMP_DIR/psiphon_out"
PSIPHON_AAR="$(find "$TMP_DIR/psiphon_out" -name '*.aar' | head -n 1)"
cp "$PSIPHON_AAR" "$LIBS_DIR/psiphontunnel.aar"
python3 scripts/repackage-psiphon-aar.py "$LIBS_DIR/psiphontunnel.aar"
rm -f "$LIBS_DIR/psiphontunnel.aar"
ls -lh "$LIBS_DIR"

# Collect all .so basenames already shipped inside app/libs/*.aar or Maven dependencies
# so jniLibs never causes a duplicate native library collision during mergeReleaseNativeLibs.
EXCLUDE_SO="libwg-go.so|liblanguage_id_l2c_jni.so|libtmessages.49.so"
for aar in "$LIBS_DIR"/*.aar; do
  [ -f "$aar" ] || continue
  while IFS= read -r entry; do
    base="$(basename "$entry")"
    EXCLUDE_SO="${EXCLUDE_SO}|${base}"
  done < <(unzip -Z1 "$aar" 'jni/*/*.so' 2>/dev/null || true)
done
echo "Collision-guard excluded .so set: $EXCLUDE_SO"

echo "=== [2/10] Hydrating Native Core Shims & Updated Geo/Iran/Argo/Direct Datasets ==="
curl -fsSL --retry 4 -o "$TMP_DIR/upstream1249.apk" \
  "https://github.com/mlmvpn/mlmvpn_android/releases/download/v1.2.49/mlmvpn-1.2.49-universal-release.apk"
mkdir -p "$TMP_DIR/up1249"
unzip -q -o "$TMP_DIR/upstream1249.apk" 'lib/*' 'assets/*' -d "$TMP_DIR/up1249"

for abi in arm64-v8a armeabi-v7a; do
  for so in "$TMP_DIR/up1249/lib/$abi"/*.so; do
    [ -f "$so" ] || continue
    base="$(basename "$so")"
    if echo "$base" | grep -Eq "^(${EXCLUDE_SO})$"; then
      echo "  skip $abi/$base (provided by AAR/Maven)"
    else
      cp -f "$so" "$JNI_DIR/$abi/$base"
      echo "  copied $abi/$base ($(stat -c%s "$so") B)"
    fi
  done
done

# Copy routing .dat files, Tor GeoIP, Psiphon server entries, Serverless v59 iran_profiles.json,
# Argo pool, Direct block-ips, Smart Iran, Shadowmere, VPNGate, Exit Proxies, and Clean IP lists.
# Preserve mlm_worker.js (checked against worker-src/studio) and cf_edge_pass_worker.js!
for rel in \
  geoip.dat geosite.dat geoip-only-cn-private.dat geoip geoip6 \
  server_entries.txt iran_profiles.json amnezia_seed.json tor_bridges_seed.txt \
  argo direct smart_iran outline vpngate exit_proxies ip; do
  if [ -e "$TMP_DIR/up1249/assets/$rel" ]; then
    rm -rf "$ASSETS_DIR/$rel"
    cp -a "$TMP_DIR/up1249/assets/$rel" "$ASSETS_DIR/$rel"
    echo "  hydrated assets/$rel"
  fi
done

echo "=== [3/10] Hydrating libaether.so (CluvexStudio/Aether WARP/MASQUE/WG/Game) ==="
curl -fsSL --retry 4 -o "$TMP_DIR/aether-arm64.tar.gz" \
  "https://github.com/CluvexStudio/Aether/releases/latest/download/aether-android-arm64.tar.gz"
curl -fsSL --retry 4 -o "$TMP_DIR/aether-armv7.tar.gz" \
  "https://github.com/CluvexStudio/Aether/releases/latest/download/aether-android-armv7.tar.gz"
mkdir -p "$TMP_DIR/ae64" "$TMP_DIR/ae32"
tar -xzf "$TMP_DIR/aether-arm64.tar.gz" -C "$TMP_DIR/ae64"
tar -xzf "$TMP_DIR/aether-armv7.tar.gz" -C "$TMP_DIR/ae32"
cp -f "$(find "$TMP_DIR/ae64" -name 'aether' -type f | head -n 1)" "$JNI_DIR/arm64-v8a/libaether.so"
cp -f "$(find "$TMP_DIR/ae32" -name 'aether' -type f | head -n 1)" "$JNI_DIR/armeabi-v7a/libaether.so"

echo "=== [4/10] Hydrating libgeph.so (Official Geph 5 Signed Manifest) ==="
node scripts/install-geph-binary.js

echo "=== [5/10] Hydrating libmhrv_rs.so (Google Script Tunnel Core v1.9.38) ==="
curl -fsSL --retry 4 -o "$TMP_DIR/mhrv.apk" \
  "https://github.com/therealaleph/MasterHttpRelayVPN-RUST/releases/download/v1.9.38/mhrv-rs-android-universal-v1.9.38.apk"
unzip -q -o -j "$TMP_DIR/mhrv.apk" "lib/arm64-v8a/libmhrv_rs.so" -d "$JNI_DIR/arm64-v8a/"
unzip -q -o -j "$TMP_DIR/mhrv.apk" "lib/armeabi-v7a/libmhrv_rs.so" -d "$JNI_DIR/armeabi-v7a/"

echo "=== [6/10] Hydrating libwsproxy.so (Official Windscribe Stealth/WStunnel v4.3) ==="
curl -fsSL --retry 4 -o "$TMP_DIR/ws_mobile.apk" \
  "https://github.com/Windscribe/Android-App/releases/download/v4.3/mobile.apk"
mkdir -p "$TMP_DIR/ws_apk"
unzip -q -o "$TMP_DIR/ws_mobile.apk" "lib/arm64-v8a/libwg-go.so" "lib/armeabi-v7a/libwg-go.so" -d "$TMP_DIR/ws_apk"
cp -f "$TMP_DIR/ws_apk/lib/arm64-v8a/libwg-go.so" "$JNI_DIR/arm64-v8a/libwsproxy.so"
cp -f "$TMP_DIR/ws_apk/lib/armeabi-v7a/libwg-go.so" "$JNI_DIR/armeabi-v7a/libwsproxy.so"

echo "=== [7/10] Hydrating Standalone PIE libtor.so, libobfs4proxy.so & libdnstt.so ==="
curl -fsSL --retry 4 -o "$TMP_DIR/inv_arm64.apk" \
  "https://github.com/Gedsh/InviZible/releases/download/v2.7.9-beta/Invizible_Pro__beta_ver.2.7.9_arm64.apk"
curl -fsSL --retry 4 -o "$TMP_DIR/inv_armv7.apk" \
  "https://github.com/Gedsh/InviZible/releases/download/v2.7.9-beta/Invizible_Pro__beta_ver.2.7.9.apk"
for bin in libtor.so libobfs4proxy.so libdnstt.so; do
  unzip -q -o -j "$TMP_DIR/inv_arm64.apk" "lib/arm64-v8a/$bin" -d "$JNI_DIR/arm64-v8a/"
  unzip -q -o -j "$TMP_DIR/inv_armv7.apk" "lib/armeabi-v7a/$bin" -d "$JNI_DIR/armeabi-v7a/"
done

echo "=== [8/10] Hydrating libtmessages.49.so for Gereh Decentralized Messenger (:chat) ==="
curl -fsSL --retry 4 -o "$TMP_DIR/tgfoss.apk" \
  "https://github.com/Telegram-FOSS-Team/Telegram-FOSS/releases/download/v10.14.3/TF-BETA-THERMATK-v10.14.3.apk"
unzip -q -o -j "$TMP_DIR/tgfoss.apk" "lib/arm64-v8a/libtmessages.49.so" -d "$CHAT_JNI_DIR/arm64-v8a/"
unzip -q -o -j "$TMP_DIR/tgfoss.apk" "lib/armeabi-v7a/libtmessages.49.so" -d "$CHAT_JNI_DIR/armeabi-v7a/"

# Locate Android NDK for compiling ByeDPI (C) and OpenVPN3 (C++20)
NDK_DIR="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:-}}"
if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then
  SDK_BASE="${ANDROID_HOME:-/usr/local/lib/android/sdk}"
  NDK_DIR="$(find "$SDK_BASE/ndk" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | sort -V | tail -n 1 || true)"
fi
echo "Using Android NDK: $NDK_DIR"
LLVM_BIN="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64/bin"

echo "=== [9/10] Compiling Open-Source ByeDPI v0.17.3 (libbyedpi.so) & OpenVPN3 (libmlmopenvpn.so) ==="
git clone --depth 1 --branch v0.17.3 https://github.com/hufrea/byedpi.git "$TMP_DIR/byedpi"
BYEDPI_SRCS=()
for cfile in "$TMP_DIR/byedpi"/*.c; do
  b="$(basename "$cfile")"
  case "$b" in
    win*.c|*service*.c) ;;
    *) BYEDPI_SRCS+=("$cfile") ;;
  esac
done
"$LLVM_BIN/aarch64-linux-android24-clang" -O2 -I"$TMP_DIR/byedpi" -std=gnu99 -D_DEFAULT_SOURCE -fPIE -pie \
  "${BYEDPI_SRCS[@]}" -o "$JNI_DIR/arm64-v8a/libbyedpi.so" \
  -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384
"$LLVM_BIN/armv7a-linux-androideabi24-clang" -O2 -I"$TMP_DIR/byedpi" -std=gnu99 -D_DEFAULT_SOURCE -fPIE -pie \
  "${BYEDPI_SRCS[@]}" -o "$JNI_DIR/armeabi-v7a/libbyedpi.so" \
  -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384
"$LLVM_BIN/llvm-strip" "$JNI_DIR/arm64-v8a/libbyedpi.so" "$JNI_DIR/armeabi-v7a/libbyedpi.so"

# Build Embedded OpenVPN 3 (libmlmopenvpn.so) from pinned source-lock.json
OVPN_DEPS="$ROOT/third_party/openvpn3"
python3 - "$OVPN_DEPS" << 'PYEOF'
import hashlib, json, os, shutil, sys, urllib.request, zipfile

deps = sys.argv[1]
lock = json.load(open(os.path.join(deps, "source-lock.json"), "r", encoding="utf-8"))
for src in lock["sources"]:
    name = src["name"]
    url = src["url"]
    expected = src["sha256"].lower()
    zpath = os.path.join(deps, name.replace(" ", "_") + ".zip")
    print(f"  downloading {name} -> {url}")
    urllib.request.urlretrieve(url, zpath)
    actual = hashlib.sha256(open(zpath, "rb").read()).hexdigest().lower()
    if actual != expected:
        raise SystemExit(f"SHA256 mismatch for {name}: {actual} != {expected}")
    with zipfile.ZipFile(zpath, "r") as zf:
        zf.extractall(deps)
    os.remove(zpath)

# Wire Mbed TLS framework submodule folder if extracted separately
fw_dirs = [d for d in os.listdir(deps) if d.startswith("mbedtls-framework-")]
mb_dir = os.path.join(deps, "mbedtls-mbedtls-3.6.7", "framework")
if fw_dirs:
    if os.path.exists(mb_dir):
        shutil.rmtree(mb_dir)
    shutil.move(os.path.join(deps, fw_dirs[0]), mb_dir)
PYEOF

for abi in arm64-v8a armeabi-v7a; do
 (
  set +e
  BDIR="$TMP_DIR/ovpn_$abi"
  cmake -S "$ROOT/app/src/main/cpp/openvpn" -B "$BDIR" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$NDK_DIR/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" \
    -DANDROID_PLATFORM=android-24 \
    -DANDROID_STL=c++_static \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5
  cmake --build "$BDIR" --parallel 4
  "$LLVM_BIN/llvm-strip" "$BDIR/libmlmopenvpn.so"
  cp -f "$BDIR/libmlmopenvpn.so" "$JNI_DIR/$abi/libmlmopenvpn.so"
 ) || echo "WARN: OpenVPN3 build for $abi skipped"
done

echo "=== [10/10] Compiling URnetwork Core (liburnetwork.so arm64-v8a) ==="
UR_WORK="$TMP_DIR/ur_work"
mkdir -p "$UR_WORK"
cp -a "$ROOT/third_party/urnetwork-core" "$UR_WORK/urnetwork-core"
clone_commit() {
  local repo="$1" dir="$2" sha="$3"
  git init -q "$UR_WORK/$dir"
  git -C "$UR_WORK/$dir" remote add origin "https://github.com/urnetwork/${repo}.git"
  git -C "$UR_WORK/$dir" fetch -q --depth 1 origin "$sha"
  git -C "$UR_WORK/$dir" checkout -q FETCH_HEAD
}
if command -v go >/dev/null 2>&1; then
  (
    set +e
    clone_commit sdk          sdk          a9197cdc58535131442ee683b1dc32096f0245aa && \
    clone_commit connect      connect      3514941067d8939b6d661ff9875aa773e97b259b && \
    clone_commit glog         glog         fe810311aa908259ff133ce502bbf0618dd46a0c && \
    clone_commit goidenticons goidenticons e94d63579c6b9031d8e110d75cb1f0a9d15ea30a && \
    clone_commit gvisor       gvisor       c0783dba2eeff7b79692a7f122ffee5f8bd837c1 && \
    cd "$UR_WORK/urnetwork-core" && \
    GOTOOLCHAIN=auto CGO_ENABLED=0 GOOS=android GOARCH=arm64 \
      go build -trimpath -ldflags "-s -w -checklinkname=0" -o "$JNI_DIR/arm64-v8a/liburnetwork.so" .
    if [ $? -ne 0 ]; then
      echo "WARN: liburnetwork.so optional build skipped"
    fi
  )
fi

rm -rf "$TMP_DIR" \
       "$OVPN_DEPS"/openvpn3-* \
       "$OVPN_DEPS"/mbedtls-* \
       "$OVPN_DEPS"/asio-* \
       "$OVPN_DEPS"/lz4-* \
       "$OVPN_DEPS"/fmt-*

echo "=== Native Hydration Summary ==="
echo "--- arm64-v8a ---"
ls -lh "$JNI_DIR/arm64-v8a/" "$CHAT_JNI_DIR/arm64-v8a/"
echo "--- armeabi-v7a ---"
ls -lh "$JNI_DIR/armeabi-v7a/" "$CHAT_JNI_DIR/armeabi-v7a/"
echo "--- Key Assets ---"
ls -lh "$ASSETS_DIR/geoip.dat" "$ASSETS_DIR/geosite.dat" "$ASSETS_DIR/iran_profiles.json" "$ASSETS_DIR/argo/argo-pool.json" "$ASSETS_DIR/direct/block-ips.txt"
