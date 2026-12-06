// Copyright (c) 2017 Pieter Wuille
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bech32.h>
#include <consensus/zap.h>

namespace bech32
{
std::string Encode(const std::string& hrp, const std::vector<uint8_t>& values, bool bip350)
{
    std::string address(hrp);
    address += '1';
    const size_t prefix = address.size();
    if (address.max_size() - prefix < 6 || values.size() > address.max_size() - prefix - 6)
        return {};
    address.resize(prefix + values.size() + 6);
    if (!zap_bech32_encode(reinterpret_cast<const uint8_t*>(hrp.data()), hrp.size(), values.data(), values.size(),
                           bip350, reinterpret_cast<uint8_t*>(&address[prefix])))
        return {};
    return address;
}

std::pair<std::string, std::vector<uint8_t>> Decode(const std::string& text, bool bip350)
{
    uint8_t hrp[90] = {}, values[90] = {};
    size_t prefix = 0, count = 0;
    if (!zap_bech32_decode(reinterpret_cast<const uint8_t*>(text.data()), text.size(), bip350,
                           hrp, values, &prefix, &count))
        return {};
    return {std::string(hrp, hrp + prefix), std::vector<uint8_t>(values, values + count)};
}
} // namespace bech32
