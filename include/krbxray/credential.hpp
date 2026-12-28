#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace krbx {

using Bytes = std::vector<std::uint8_t>;

struct Principal {
    std::int32_t name_type = 0;
    std::string realm;
    std::vector<std::string> components;

    // Name type is only a hint (RFC 4120 6.2), so it doesn't take part in this.
    bool same_name(const Principal& other) const {
        return realm == other.realm && components == other.components;
    }
};

// The part of a Ticket that is readable without the service key.
struct TicketInfo {
    Principal server;
    std::int32_t enctype = 0;
    std::optional<std::int64_t> kvno;
    std::size_t cipher_size = 0;
    Bytes cipher; // the encrypted EncTicketPart
};

struct SessionKey {
    std::int32_t enctype = 0;
    Bytes data;
};

struct TypedData {
    std::uint16_t type = 0;
    Bytes data;
};

// Seconds since the epoch, 0 if not set. A ccache has 32 unsigned bits for
// these, a kirbi can hold anything up to the year 9999.
struct Times {
    std::int64_t auth = 0;
    std::int64_t start = 0;
    std::int64_t end = 0;
    std::int64_t renew_till = 0;

    std::int64_t effective_start() const { return start ? start : auth; }
};

struct Credential {
    Principal client;
    Principal server;
    SessionKey key;
    Times times;
    bool is_skey = false;
    std::uint32_t flags = 0;
    std::vector<TypedData> addresses;
    std::vector<TypedData> authdata;
    Bytes ticket;
    Bytes second_ticket;

    // Decoded from `ticket`. If that failed, ticket_error says why.
    std::optional<TicketInfo> ticket_info;
    std::string ticket_error;
    bool ticket_withheld = false; // Windows listed it but didn't give it to us

    // The rest of the metadata was encrypted or damaged, so only the ticket
    // fields and `server` (copied from the ticket) mean anything.
    bool ticket_only = false;

    // True if the ticket names a different server than the entry does.
    // Referrals and aliases do this too, it isn't proof of tampering.
    bool server_mismatch() const {
        return ticket_info && !ticket_info->server.same_name(server);
    }
};

// A credential plus where it was found in the file.
struct Entry {
    Credential cred;
    std::size_t offset = 0;
    std::size_t size = 0;

    // ccache only: a setting that libkrb5 stores as a fake credential
    bool is_config = false;

    // ccache only: MIT doesn't shrink the file when a credential is removed,
    // it overwrites the times and leaves the rest in place
    bool is_removed = false;
};

} // namespace krbx
