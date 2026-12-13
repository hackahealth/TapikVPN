#!/usr/bin/env bash
# Build the OpenVPN 2 client (GPLv2, https://openvpn.net) for Android as app/src/main/jniLibs/<abi>/libopenvpn.so,
# with mbed TLS (Apache-2.0), LZO (GPLv2) and LZ4 (BSD). The app runs it as a separate program and gives it the
# VPN interface through its management socket (OpenVPN's TARGET_ANDROID support).
# Needs: ANDROID_NDK_HOME (or ANDROID_HOME with ndk/27.2.12479018), cmake, make, curl.
set -euo pipefail
OPENVPN=2.6.14; OPENVPN_SHA=9eb6a6618352f9e7b771a9d38ae1631b5edfeed6d40233e243e602ddf2195e7a
MBEDTLS=3.6.5;  MBEDTLS_SHA=4a11f1777bb95bf4ad96721cac945a26e04bf19f57d905f241fe77ebeddf46d8
LZO=2.10;       LZO_SHA=c0f892943208266f9b6543b3ae308fab6284c5c90e627931446fb49b4221a072
LZ4=1.9.4;      LZ4_SHA=0b0e3aa07c8c063ddf40b082bdf7e37a1562bda40a0ff5272957f3e987e0e54b
API=26
ABIS="${ABIS:-armeabi-v7a arm64-v8a x86 x86_64}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/app/src/main/jniLibs"
WORK="${WORK:-$ROOT/build/openvpn-src}"
NDK="${ANDROID_NDK_HOME:-${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/27.2.12479018}"
TOOLS="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
[ -x "$TOOLS/clang" ] || { echo "Android NDK not found at $NDK" >&2; exit 1; }

stamp="$OUT/.openvpn-$OPENVPN"
if [ -f "$stamp" ] && for a in $ABIS; do [ -f "$OUT/$a/libopenvpn.so" ] || exit 1; done; then
  echo "OpenVPN $OPENVPN already built"; exit 0
fi

mkdir -p "$WORK"; cd "$WORK"
fetch() { # url file sha
  if [ ! -f "$2" ] || ! echo "$3  $2" | sha256sum -c --quiet - 2>/dev/null; then
    curl -fsSL --retry 4 -o "$2" "$1"
    echo "$3  $2" | sha256sum -c --quiet - || { echo "checksum mismatch: $2" >&2; rm -f "$2"; exit 1; }
  fi
}
fetch "https://swupdate.openvpn.net/community/releases/openvpn-$OPENVPN.tar.gz" openvpn.tar.gz $OPENVPN_SHA
fetch "http://archive.ubuntu.com/ubuntu/pool/universe/m/mbedtls/mbedtls_$MBEDTLS.orig.tar.bz2" mbedtls.tar.bz2 $MBEDTLS_SHA
fetch "http://archive.ubuntu.com/ubuntu/pool/main/l/lzo2/lzo2_$LZO.orig.tar.gz" lzo.tar.gz $LZO_SHA
fetch "http://archive.ubuntu.com/ubuntu/pool/main/l/lz4/lz4_$LZ4.orig.tar.gz" lz4.tar.gz $LZ4_SHA

for abi in $ABIS; do
  case $abi in
    armeabi-v7a) triple=armv7a-linux-androideabi; host=arm-linux-androideabi ;;
    arm64-v8a)   triple=aarch64-linux-android;    host=aarch64-linux-android ;;
    x86)         triple=i686-linux-android;       host=i686-linux-android ;;
    x86_64)      triple=x86_64-linux-android;     host=x86_64-linux-android ;;
  esac
  B="$WORK/$abi"; P="$B/prefix"
  rm -rf "$B"; mkdir -p "$B" "$P"
  export CC="$TOOLS/$triple$API-clang" AR="$TOOLS/llvm-ar" RANLIB="$TOOLS/llvm-ranlib" STRIP="$TOOLS/llvm-strip"
  export CFLAGS="-O2 -fPIC -ffunction-sections -fdata-sections" LDFLAGS="-Wl,--gc-sections -Wl,-z,max-page-size=16384"

  tar xf mbedtls.tar.bz2 -C "$B"
  cmake -S "$B/mbedtls-$MBEDTLS" -B "$B/mbedtls-build" -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI=$abi -DANDROID_PLATFORM=android-$API -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$P" \
    -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF -DMBEDTLS_FATAL_WARNINGS=OFF >/dev/null
  cmake --build "$B/mbedtls-build" -j"$(nproc)" --target install >/dev/null

  tar xf lzo.tar.gz -C "$B"
  (cd "$B/lzo-$LZO" && ./configure --host=$host --prefix="$P" --disable-shared --enable-static >/dev/null && make -j"$(nproc)" install >/dev/null)

  tar xf lz4.tar.gz -C "$B"
  make -C "$B/lz4-$LZ4/lib" -j"$(nproc)" liblz4.a CC="$CC" AR="$AR" >/dev/null
  cp "$B/lz4-$LZ4/lib/liblz4.a" "$P/lib/"; cp "$B/lz4-$LZ4/lib/lz4.h" "$B/lz4-$LZ4/lib/lz4hc.h" "$B/lz4-$LZ4/lib/lz4frame.h" "$P/include/"

  tar xf openvpn.tar.gz -C "$B"
  (cd "$B/openvpn-$OPENVPN" && \
    CFLAGS="$CFLAGS -DTARGET_ANDROID -I$P/include" LDFLAGS="$LDFLAGS -L$P/lib -pie" \
    LZO_CFLAGS="-I$P/include" LZO_LIBS="-L$P/lib -llzo2" LZ4_CFLAGS="-I$P/include" LZ4_LIBS="-L$P/lib -llz4" \
    MBEDTLS_CFLAGS="-I$P/include" MBEDTLS_LIBS="-L$P/lib -lmbedtls -lmbedx509 -lmbedcrypto" \
    LIBCAPNG_CFLAGS=" " LIBCAPNG_LIBS=" " \
    ./configure --host=$host --with-crypto-library=mbedtls --disable-plugins --disable-dco --disable-iproute2 \
      --disable-selinux --disable-systemd --disable-unit-tests --enable-lzo --enable-lz4 --disable-plugin-auth-pam \
      --disable-plugin-down-root >/dev/null && \
    sed -i -e '/#define HAVE_LIBCAPNG/d' -e '/#define TARGET_LINUX 1/d' -e '/#define ENABLE_SITNL 1/d' \
      -e '/#define ENABLE_FEATURE_TUN_PERSIST 1/d' config.h && \
    make -j"$(nproc)" -C src/compat >/dev/null && make -j"$(nproc)" -C src/openvpn openvpn >/dev/null)
  mkdir -p "$OUT/$abi"
  "$STRIP" -o "$OUT/$abi/libopenvpn.so" "$B/openvpn-$OPENVPN/src/openvpn/openvpn"
  echo "built $abi: $(stat -c %s "$OUT/$abi/libopenvpn.so") bytes"
done
touch "$stamp"
