#!/bin/sh
# libtool selects the platform object path and adds the native compiler's
# PIC switches. rustc always emits PIC for this object.
set -eu
source_file=
object_file=
while test "$#" -gt 0; do
    case "$1" in
        *.rs) source_file=$1 ;;
        -o) shift; object_file=$1 ;;
    esac
    shift
done
: "${source_file:?missing Rust source}" "${object_file:?missing object path}"
if test -n "${ZAP_RUST_TARGET:-}"; then
    set -- --target "$ZAP_RUST_TARGET"
fi
exec "$RUSTC" --edition=2021 --crate-name zap_rules --crate-type staticlib --emit=obj \
    -C relocation-model=pic -C panic=abort -C opt-level=2 -C lto=fat -C codegen-units=1 \
    "$@" "$source_file" -o "$object_file"
