#pragma once

#include <krbxray/credential.hpp>
#include <krbxray/error.hpp>

#include <span>

namespace krbx {

// Reads the unencrypted fields of a DER encoded Ticket (RFC 4120 5.3).
TicketInfo parse_ticket(std::span<const std::uint8_t> der);

} // namespace krbx
