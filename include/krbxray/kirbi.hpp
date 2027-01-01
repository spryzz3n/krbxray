#pragma once

#include <krbxray/credential.hpp>
#include <krbxray/error.hpp>

#include <span>

namespace krbx {

// A KRB-CRED message (RFC 4120 5.8), which is what a .kirbi file is.
struct Kirbi {
    // 0 means the metadata is in the clear, as in files from the usual tools.
    // Otherwise only the tickets themselves could be read.
    std::int32_t enctype = 0;
    std::vector<Entry> entries;

    // Set when the metadata was corrupt or didn't line up with the tickets.
    std::optional<ParseError> error;

    bool encrypted() const { return enctype != 0; }
};

bool looks_like_kirbi(std::span<const std::uint8_t> data);

// Throws ParseError if the outer message is unusable.
Kirbi parse_kirbi(std::span<const std::uint8_t> data);

} // namespace krbx
