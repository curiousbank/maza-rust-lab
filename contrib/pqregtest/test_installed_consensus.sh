#!/bin/sh
# Use the install prefix selected by pkg-config. Run this against a static-only
# installation to check that the archive includes the Rust and secp256k1 code.
set -eu
dir=$(mktemp -d)
trap 'rm -f "$dir/check.cpp" "$dir/check"; rmdir "$dir"' EXIT
cat > "$dir/check.cpp" <<'CPP'
#include <bitcoinconsensus.h>
int main() {
    // One input with an empty scriptSig, one zero-valued output, lock time 0.
    unsigned char tx[60] = {};
    tx[0] = 1;
    tx[4] = 1;
    tx[46] = 1;
    unsigned char script[] = {0x51}; // OP_TRUE
    bitcoinconsensus_error err = bitcoinconsensus_ERR_TX_DESERIALIZE;
    if (bitcoinconsensus_version() != BITCOINCONSENSUS_API_VER) return 1;
    int valid = bitcoinconsensus_verify_script(script, sizeof(script), tx, sizeof(tx), 0, 0, &err);
    return valid == 1 && err == bitcoinconsensus_ERR_OK ? 0 : 1;
}
CPP
"${CXX:-c++}" "$dir/check.cpp" $(pkg-config --cflags --libs --static libbitcoinconsensus) -o "$dir/check"
"$dir/check"
