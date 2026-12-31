#include <krbxray/ccache.hpp>

#include <krbxray/ticket.hpp>

#include "reader.hpp"

namespace krbx {
namespace {

constexpr std::uint16_t kTagKdcOffset = 1;

std::string to_text(std::span<const std::uint8_t> b) {
    return {b.begin(), b.end()};
}

Bytes to_bytes(std::span<const std::uint8_t> b) {
    return {b.begin(), b.end()};
}

Principal read_principal(Reader& r) {
    Principal p;
    p.name_type = static_cast<std::int32_t>(r.u32("principal name type"));
    auto count = r.u32("principal component count");
    p.realm = to_text(r.counted("realm"));
    // count comes from the file, so don't reserve() with it
    for (std::uint32_t i = 0; i < count; i++)
        p.components.push_back(to_text(r.counted("principal component")));
    return p;
}

SessionKey read_key(Reader& r, int version) {
    SessionKey key;
    // enctypes can be negative
    key.enctype = static_cast<std::int16_t>(r.u16("key enctype"));
    if (version == 3)
        r.u16("key enctype"); // v3 writes it twice
    key.data = to_bytes(r.counted("session key"));
    return key;
}

std::vector<TypedData> read_typed_list(Reader& r, const char* what) {
    std::vector<TypedData> list;
    auto count = r.u32(what);
    for (std::uint32_t i = 0; i < count; i++) {
        TypedData item;
        item.type = r.u16(what);
        item.data = to_bytes(r.counted(what));
        list.push_back(std::move(item));
    }
    return list;
}

Credential read_credential(Reader& r, int version) {
    Credential c;
    c.client = read_principal(r);
    c.server = read_principal(r);
    c.key = read_key(r, version);
    c.times.auth = r.u32("authtime");
    c.times.start = r.u32("starttime");
    c.times.end = r.u32("endtime");
    c.times.renew_till = r.u32("renew-till");
    c.is_skey = r.u8("is_skey") != 0;
    c.flags = r.u32("ticket flags");
    c.addresses = read_typed_list(r, "addresses");
    c.authdata = read_typed_list(r, "authdata");
    c.ticket = to_bytes(r.counted("ticket"));
    c.second_ticket = to_bytes(r.counted("second ticket"));
    return c;
}

int read_version(Reader& r) {
    auto magic = r.u16("version");
    switch (magic) {
    case 0x0504:
        return 4;
    case 0x0503:
        return 3;
    case 0x0502:
    case 0x0501:
        throw ParseError(0, "ccache version " + std::to_string(magic & 0xff) +
                                " is not supported (native byte order, obsolete)");
    }
    if (magic >> 8 == 0x76)
        throw ParseError(0, "not a ccache, looks like a kirbi (KRB-CRED) file");
    throw ParseError(0, "not a ccache file");
}

void read_header(Reader& r, Ccache& cc) {
    auto len = r.u16("header length");
    auto start = r.offset();
    Reader h(r.take(len, "header"), start);
    while (!h.at_end()) {
        auto tag = h.u16("header tag");
        auto size = h.u16("header field length");
        auto field_start = h.offset();
        Reader field(h.take(size, "header field"), field_start);
        if (tag == kTagKdcOffset && size == 8) {
            KdcOffset off;
            off.seconds = static_cast<std::int32_t>(field.u32("kdc offset"));
            off.microseconds = static_cast<std::int32_t>(field.u32("kdc offset"));
            cc.kdc_offset = off;
        }
        // anything else is skipped, as the format doc asks
    }
}

bool is_config(const Principal& s) {
    // the realm is changed to X-RMED-CONF: when a config entry gets removed
    return (s.realm == "X-CACHECONF:" || s.realm == "X-RMED-CONF:") &&
           !s.components.empty() && s.components[0] == "krb5_ccache_conf_data";
}

Entry read_entry(Reader& r, int version) {
    Entry e;
    e.offset = r.offset();
    e.cred = read_credential(r, version);
    e.size = r.offset() - e.offset;
    e.is_config = is_config(e.cred.server);
    e.is_removed = e.cred.times.end == 0 && e.cred.times.auth != 0;

    if (!e.is_config) {
        try {
            e.cred.ticket_info = parse_ticket(e.cred.ticket);
        } catch (const ParseError& err) {
            e.cred.ticket_error = err.what();
        }
    }
    return e;
}

} // namespace

Ccache parse_ccache(std::span<const std::uint8_t> data) {
    Reader r(data);
    Ccache cc;
    cc.version = read_version(r);
    if (cc.version == 4)
        read_header(r, cc);
    cc.default_principal = read_principal(r);

    try {
        while (!r.at_end())
            cc.entries.push_back(read_entry(r, cc.version));
    } catch (const ParseError& err) {
        // no framing between credentials, so there's nothing to resync on
        cc.error = err;
    }
    return cc;
}

Principal parse_principal(std::span<const std::uint8_t> data) {
    Reader r(data);
    return read_principal(r);
}

void add_credential(Ccache& cc, std::span<const std::uint8_t> data) {
    Reader r(data);
    try {
        cc.entries.push_back(read_entry(r, 4));
    } catch (const ParseError& err) {
        cc.error = err;
    }
}

} // namespace krbx
