#!/usr/bin/env bash
#
# Finds or builds the native libraries this shard links against, and records
# the choice in ext/build-config, which src/ngtcp2/bindings/link.cr reads at
# compile time.
#
# The one invariant that matters: a process must contain exactly one OpenSSL.
# Crystal's standard library creates the SSL objects and libngtcp2_crypto_ossl
# operates on them, so both have to resolve to the same libssl and libcrypto.
# The outcome is therefore one of:
#
#   NGTCP2=system   OPENSSL=system    system ngtcp2 passes the probe below
#   NGTCP2=bundled  OPENSSL=system    system OpenSSL has the QUIC TLS API
#   NGTCP2=bundled  OPENSSL=bundled   system OpenSSL is too old; both are built
#                                     as shared libraries, and Crystal programs
#                                     link the bundled OpenSSL instead of the
#                                     system one
#
# A bundled ngtcp2 can also reset streams with partial delivery, thanks to the
# patch in patches/. RESET_STREAM_AT=1 in ext/build-config says that the chosen
# copy can.
#
# Environment:
#   NGTCP2_BUNDLED=1    build ngtcp2 even if a usable system copy exists
#   OPENSSL_BUNDLED=1   build OpenSSL too (implies NGTCP2_BUNDLED=1)
set -euo pipefail

NGTCP2_VERSION=1.27.0
NGTCP2_SHA256=de9ca2a5b23715d465af6345272155a629fff0c4cd61e2cf4d60d1605dd22f77
NGTCP2_URL="https://github.com/ngtcp2/ngtcp2/releases/download/v${NGTCP2_VERSION}/ngtcp2-${NGTCP2_VERSION}.tar.gz"
NGTCP2_MINIMUM=1.26.0

OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"
OPENSSL_MINIMUM=3.5.0

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT="$ROOT/ext"
INSTALL="$EXT/install"
CONFIG="$EXT/build-config"
PATCH="$ROOT/patches/ngtcp2-reset-stream-at.patch"
JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"

say() { printf '%s\n' "$*"; }
die() {
  printf 'ngtcp2: error: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required $2"
}

verify_sha256() {
  local file="$1" expected="$2" actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file")"
  else
    actual="$(shasum -a 256 "$file")"
  fi
  actual="${actual%% *}"
  [ "$actual" = "$expected" ] ||
    die "checksum mismatch for $(basename "$file"): expected $expected, got $actual"
}

# fetch URL SHA256 DIRECTORY: downloads, verifies, and only then unpacks.
fetch() {
  local url="$1" sha256="$2" directory="$3" archive
  archive="$EXT/download/$(basename "$url")"
  mkdir -p "$EXT/download"
  if [ ! -f "$archive" ]; then
    require_command curl "to download $url"
    say "Downloading $url"
    curl --fail --silent --show-error --location --retry 3 --output "$archive.part" "$url"
    mv "$archive.part" "$archive"
  fi
  verify_sha256 "$archive" "$sha256"
  rm -rf "$directory"
  mkdir -p "$directory"
  tar -xzf "$archive" -C "$directory" --strip-components=1
}

# Compiles and runs a program against the system libraries using the flags a
# Crystal build would use. This checks versions, headers, the presence of
# libngtcp2_crypto_ossl, and that it shares its OpenSSL with us: looking up a
# method table through that library must give the same address as calling the
# function directly. src/ngtcp2/runtime.cr repeats the check in every program.
system_ngtcp2_usable() {
  pkg-config --atleast-version="$NGTCP2_MINIMUM" libngtcp2 2>/dev/null || return 1
  pkg-config --exists libngtcp2_crypto_ossl 2>/dev/null || return 1
  local work status=0
  work="$(mktemp -d)"
  cat >"$work/probe.c" <<'PROBE'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

int main(void) {
  Dl_info info;
  void *lib;
  const void *(*sha256)(void), *(*method)(void);

  if (!ngtcp2_version(NGTCP2_VERSION_NUM)) return 2;
  if (OpenSSL_version_num() < 0x30500000UL) return 3;
  if (ngtcp2_crypto_ossl_init() != 0) return 4;
  if (!dladdr(dlsym(RTLD_DEFAULT, "ngtcp2_crypto_ossl_init"), &info)) return 5;
  if (!(lib = dlopen(info.dli_fname, RTLD_LAZY))) return 6;
  *(void **)&sha256 = dlsym(lib, "EVP_sha256");
  *(void **)&method = dlsym(lib, "TLS_method");
  if (!sha256 || sha256() != (const void *)EVP_sha256()) return 7;
  if (!method || method() != (const void *)TLS_method()) return 8;
  return 0;
}
PROBE
  # shellcheck disable=SC2046
  "${CC:-cc}" -o "$work/probe" "$work/probe.c" \
    $(pkg-config --cflags libngtcp2_crypto_ossl libngtcp2 libssl libcrypto) \
    $(pkg-config --libs libngtcp2_crypto_ossl libngtcp2 libssl libcrypto) -ldl \
    >"$work/log" 2>&1 && "$work/probe" || status=$?
  if [ "$status" -ne 0 ]; then
    say "System ngtcp2 was found but failed the compatibility probe (status $status):"
    sed 's/^/  /' "$work/log"
  fi
  rm -rf "$work"
  return "$status"
}

# Whether the headers and the library of the system have RESET_STREAM_AT. The
# signature has to be the one that the bindings use.
system_reset_stream_at() {
  local work status=0
  work="$(mktemp -d)"
  cat >"$work/probe.c" <<'PROBE'
#include <stddef.h>
#include <ngtcp2/ngtcp2.h>

int ngtcp2_conn_shutdown_stream_write_at(ngtcp2_conn *conn, uint32_t flags,
                                         int64_t stream_id,
                                         uint64_t app_error_code,
                                         uint64_t reliable_size);
uint64_t ngtcp2_conn_get_stream_rx_last_offset(const ngtcp2_conn *conn,
                                               int64_t stream_id);

_Static_assert(offsetof(ngtcp2_transport_params, reset_stream_at) ==
                   offsetof(ngtcp2_transport_params, version_info_present) + 1,
               "reset_stream_at offset must match bindings");

int main(void) {
  ngtcp2_transport_params params;
  ngtcp2_transport_params_default_versioned(NGTCP2_TRANSPORT_PARAMS_V2, &params);
  return params.reset_stream_at || !ngtcp2_conn_shutdown_stream_write_at ||
         !ngtcp2_conn_get_stream_rx_last_offset;
}
PROBE
  # shellcheck disable=SC2046
  "${CC:-cc}" -o "$work/probe" "$work/probe.c" $(pkg-config --cflags --libs libngtcp2) \
    >/dev/null 2>&1 && "$work/probe" || status=1
  rm -rf "$work"
  return "$status"
}

build_openssl() {
  local stamp="$INSTALL/.openssl-$OPENSSL_VERSION" source="$EXT/openssl" openssldir
  [ -f "$stamp" ] && { say "OpenSSL $OPENSSL_VERSION is already built"; return; }
  require_command perl "to build OpenSSL"
  require_command make "to build OpenSSL"
  fetch "$OPENSSL_URL" "$OPENSSL_SHA256" "$source"

  # Keep reading the system's trust store and openssl.cnf. With a private
  # OPENSSLDIR there would be no CA certificates and every verification of a
  # public server would fail.
  openssldir="$(openssl version -d 2>/dev/null | sed -n 's/^OPENSSLDIR: "\(.*\)"$/\1/p')"
  [ -n "$openssldir" ] || openssldir=/etc/ssl

  say "Building OpenSSL $OPENSSL_VERSION (this takes a few minutes)"
  (
    cd "$source"
    ./Configure --prefix="$INSTALL" --openssldir="$openssldir" --libdir=lib \
      shared no-tests no-docs no-apps "-Wl,-rpath,$INSTALL/lib"
    make -j"$JOBS"
    make install_dev install_runtime_libs install_modules
  ) >"$EXT/openssl-build.log" 2>&1 || {
    tail -n 40 "$EXT/openssl-build.log" >&2
    die "OpenSSL build failed; full log in $EXT/openssl-build.log"
  }
  touch "$stamp"
}

build_ngtcp2() {
  local openssl="$1"
  local stamp source="$EXT/ngtcp2"
  # FindOpenSSL ignores PKG_CONFIG_PATH once OPENSSL_ROOT_DIR is given, so
  # the libraries it uses are exactly the ones Crystal will link.
  local openssl_root="$INSTALL" openssl_id="$OPENSSL_VERSION"
  if [ "$openssl" = system ]; then
    openssl_root="$(pkg-config --variable=prefix libssl)"
    openssl_id="$(pkg-config --modversion libssl)-$openssl_root"
  fi
  local openssl_hash
  openssl_hash="$(printf '%s' "$openssl_id" | cksum | cut -d ' ' -f 1)"
  stamp="$INSTALL/.ngtcp2-$NGTCP2_VERSION-openssl-$openssl-$openssl_hash-patch-$(cksum <"$PATCH" | cut -d ' ' -f 1)"
  [ -f "$stamp" ] && { say "ngtcp2 $NGTCP2_VERSION is already built"; return; }
  require_command cmake "to build ngtcp2"
  require_command patch "to build ngtcp2"
  fetch "$NGTCP2_URL" "$NGTCP2_SHA256" "$source"
  patch -d "$source" -p1 --batch --forward <"$PATCH" >"$EXT/ngtcp2-patch.log" 2>&1 || {
    cat "$EXT/ngtcp2-patch.log" >&2
    die "the patch for ngtcp2 does not apply"
  }
  rm -f "$INSTALL"/.ngtcp2-* "$INSTALL"/lib/libngtcp2*

  say "Building ngtcp2 $NGTCP2_VERSION against $openssl OpenSSL"
  {
    cmake -S "$source" -B "$source/build" \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX="$INSTALL" \
      -DCMAKE_INSTALL_LIBDIR=lib \
      -DCMAKE_INSTALL_RPATH="$INSTALL/lib" \
      -DCMAKE_INSTALL_RPATH_USE_LINK_PATH=ON \
      -DOPENSSL_ROOT_DIR="$openssl_root" \
      -DOPENSSL_USE_STATIC_LIBS=OFF \
      -DENABLE_OPENSSL=ON \
      -DENABLE_LIB_ONLY=ON \
      -DENABLE_SHARED_LIB=ON \
      -DENABLE_STATIC_LIB=OFF \
      -DBUILD_TESTING=OFF &&
      cmake --build "$source/build" --parallel "$JOBS" &&
      cmake --install "$source/build"
  } >"$EXT/ngtcp2-build.log" 2>&1 || {
    tail -n 40 "$EXT/ngtcp2-build.log" >&2
    die "ngtcp2 build failed; full log in $EXT/ngtcp2-build.log"
  }
  compgen -G "$INSTALL/lib/libngtcp2_crypto_ossl.*" >/dev/null ||
    die "ngtcp2 was built without its OpenSSL backend; see $EXT/ngtcp2-build.log"
  touch "$stamp"
}

main() {
  require_command pkg-config "to locate OpenSSL and ngtcp2"
  require_command "${CC:-cc}" "to check the native libraries"
  mkdir -p "$EXT"

  local ngtcp2=bundled openssl=system reset_stream_at=1
  if [ "${OPENSSL_BUNDLED:-0}" = 1 ] ||
    ! pkg-config --atleast-version="$OPENSSL_MINIMUM" libssl 2>/dev/null; then
    openssl=bundled
  elif [ "${NGTCP2_BUNDLED:-0}" != 1 ] && system_ngtcp2_usable; then
    ngtcp2=system
  fi

  if [ "$ngtcp2" = system ] && ! system_reset_stream_at; then reset_stream_at=0; fi

  [ "$openssl" = bundled ] && build_openssl
  [ "$ngtcp2" = bundled ] && build_ngtcp2 "$openssl"

  {
    say "# Generated by scripts/build-ngtcp2.sh; read by src/ngtcp2/bindings/link.cr"
    say "NGTCP2=$ngtcp2"
    say "OPENSSL=$openssl"
    say "RESET_STREAM_AT=$reset_stream_at"
    # The system can have several; link the one ngtcp2 was built against.
    [ "$openssl" = system ] && say "OPENSSL_LIBDIR=$(pkg-config --variable=libdir libssl)"
  } >"$CONFIG"
  say "Native libraries: ngtcp2=$ngtcp2 openssl=$openssl"
}

main "$@"
