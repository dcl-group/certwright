#!/bin/bash
# Test-only host for immutable archives. Use only inside the private loopback namespace.
set -euo pipefail
umask 077
cd /work
test "$(id -u)" = 65534
test "$(uname -m)" = x86_64
test ! -s /etc/resolv.conf
test "$(ls /sys/class/net)" = lo
test "$(wc -l </proc/net/route)" = 1
test ! -e /var/run/docker.sock
test ! -e /root/.cargo
export HOME=/work/home TMPDIR=/tmp CARGO_HOME=/work/cargo
export CARGO_TARGET_DIR=/work/output/target CARGO_BUILD_BUILD_DIR=/work/output/build
export CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 CARGO_TERM_COLOR=never
export RUST_TEST_THREADS=1 RAYON_NUM_THREADS=2 CMAKE_BUILD_PARALLEL_LEVEL=2
export LC_ALL=C TZ=UTC
case "$1" in
  1.99.0|1.100.1) ;;
  *) exit 2 ;;
esac
export PATH="/work/tools/$1/bin:/work/tools/bin:/work/tools/cc/usr/bin:/usr/local/bin:/usr/bin:/bin"
export LD_LIBRARY_PATH=/work/tools/cc/usr/lib/x86_64-linux-gnu:/work/tools/cc/lib/x86_64-linux-gnu
case "$2" in
  prepare)
    mkdir -p "$HOME" "$CARGO_HOME" /work/src /work/output
    if test -f /bundle.tar.gz; then
      tar xzf /bundle.tar.gz
    fi
    tar xf /input/registry.tar -C "$CARGO_HOME"
    tar xf /input/source.tar -C /work/src
    mkdir /work/src/dev/certwright/tests/local_pebble
    cp /work/src/dev/scripts/pebble/*.rs /work/src/dev/certwright/tests/local_pebble/
    ;;
  run)
    mkdir -m700 evidence
    tar -xm
    ;;
  *) exit 2 ;;
esac
test "$(rustc -V | cut -d' ' -f2)" = "$1"
test "$(cargo -V | cut -d' ' -f2)" = "$1"
rustc -V
cd /work/src
sha256sum --quiet -c /input/inputs.sha256
cd dev
for src in scripts/pebble/*.rs; do
  cmp "$src" "certwright/tests/local_pebble/${src##*/}"
done
if test "$2" = prepare; then
  cargo test --frozen --features https -p certwright --test local_pebble --no-run
else
  cargo test --frozen --features https -p certwright --test local_pebble -- --test-threads=1 --nocapture
fi
cd ..
sha256sum --quiet -c /input/inputs.sha256
echo 'The archived source and fixture hashes match.'
