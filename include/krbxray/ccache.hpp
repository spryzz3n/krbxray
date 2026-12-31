#pragma once

#include <krbxray/credential.hpp>
#include <krbxray/error.hpp>

#include <span>

namespace krbx {

struct KdcOffset {
    std::int32_t seconds = 0;
    std::int32_t microseconds = 0;
};

struct Ccache {
    int version = 0;
    std::optional<KdcOffset> kdc_offset;
    Principal default_principal;
    std::vector<Entry> entries;

    // Set when a credential was cut short or corrupt. Entries before it are
    // still valid.
    std::optional<ParseError> error;
};

// Throws ParseError if the version, header or default principal is unusable.
Ccache parse_ccache(std::span<const std::uint8_t> data);

// KEYRING and KCM keep the same v4 records, but one at a time. A bad record
// sets cc.error, with an offset into that record.
Principal parse_principal(std::span<const std::uint8_t> data);
void add_credential(Ccache& cc, std::span<const std::uint8_t> data);

} // namespace krbx
