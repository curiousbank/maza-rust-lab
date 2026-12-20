#!/bin/sh
# Use the install prefix selected by pkg-config. Run this against a static-only
# installation to check that the archive includes the Rust and secp256k1 code.
set -eu
dir=$(mktemp -d)
trap 'rm -f "$dir/check.cpp" "$dir/check"; rmdir "$dir"' EXIT
cat > "$dir/check.cpp" <<'CPP'
#include <bitcoinconsensus.h>
#include <vector>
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
    if (valid != 1 || err != bitcoinconsensus_ERR_OK) return 2;

    std::vector<unsigned char> child = {2, 0, 0x50, 0x5a, 0, 2};
    child.insert(child.end(), tx + 4, tx + 56);
    child.push_back(1);
    child.insert(child.end(), 32, 0x55);
    child.push_back(0);
    child.insert(child.end(), tx + 56, tx + 60);
    if (bitcoinconsensus_verify_script(script, sizeof(script), child.data(), child.size(), 0, 0, &err) != 0 ||
        err != bitcoinconsensus_ERR_AMOUNT_REQUIRED) return 3;
    valid = bitcoinconsensus_verify_script_with_amount(script, sizeof(script), 0, child.data(), child.size(), 0, 0, &err);
    return valid == 1 && err == bitcoinconsensus_ERR_OK ? 0 : 4;
}
CPP
"${CXX:-c++}" "$dir/check.cpp" $(pkg-config --cflags --libs --static libbitcoinconsensus) -o "$dir/check"
"$dir/check"
