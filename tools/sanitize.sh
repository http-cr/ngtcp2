#!/usr/bin/env bash
#
# Runs the specs and the soak test with an ngtcp2 that checks its memory accesses
# (AddressSanitizer and UndefinedBehaviorSanitizer), so that a wrong size or a
# dangling pointer passed by this shard is noticed where it does harm.
#
# Rebuilds the bundled ngtcp2 in ext for this; run scripts/build-ngtcp2.sh after
# removing ext/install/.ngtcp2-* to get the normal one back. Needs clang.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

export CC="${CC:-clang}" NGTCP2_BUNDLED=1
# OpenSSL is built without the sanitizers, if it has to be built at all.
scripts/build-ngtcp2.sh
rm -f ext/install/.ngtcp2-*
flags="-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g"
if [ "$(uname)" = Linux ]; then
  # The runtime is a shared library that has to be loaded first.
  runtime="$("$CC" -print-file-name="libclang_rt.asan-$(uname -m).so")"
  [ -f "$runtime" ] || runtime="$("$CC" -print-file-name=libclang_rt.asan.so)"
  preload="LD_PRELOAD=$runtime"
  flags="$flags -shared-libasan"
  # The libraries need it, and the linker wants to see for itself.
  link_flags="-Wl,-rpath-link,$(dirname "$runtime")"
else
  runtime="$("$CC" -print-file-name=libclang_rt.asan_osx_dynamic.dylib)"
  preload="DYLD_INSERT_LIBRARIES=$runtime"
  link_flags=""
fi
[ -f "$runtime" ] || { echo "The AddressSanitizer runtime of $CC was not found" >&2; exit 1; }
CFLAGS="$flags" scripts/build-ngtcp2.sh

# Memory held by garbage looks like a leak.
export ASAN_OPTIONS=detect_leaks=0
work="$(mktemp -d)"
trap 'rm -rf "$work" spec/sanitize_all.cr' EXIT
# Not the examples of the documentation, which run the compiler.
printf 'require "./ngtcp2_spec"\nrequire "./ngtcp2/**"\n' > spec/sanitize_all.cr
crystal build tools/asan_control.cr --link-flags "$link_flags" -o "$work/control"
crystal build spec/sanitize_all.cr --link-flags "$link_flags" -o "$work/specs"
crystal build tools/soak.cr --link-flags "$link_flags" -o "$work/soak"

if env "$preload" "$work/control" > "$work/log" 2>&1 || ! grep -q 'heap-buffer-overflow' "$work/log"; then
  cat "$work/log"
  echo "FAILED: the sanitizer does not work" >&2
  exit 1
fi
# The sanitizer does not reuse freed memory for long, so growth means nothing.
env "$preload" "$work/specs" --tag '~memory'
env "$preload" "$work/soak" 100 4 --ignore-growth
