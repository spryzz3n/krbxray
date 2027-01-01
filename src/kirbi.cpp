#include <krbxray/kirbi.hpp>

#include <krbxray/ticket.hpp>

#include "der.hpp"

namespace krbx {
namespace {

constexpr auto kKrbCred = der::application(22);
constexpr auto kEncKrbCredPart = der::application(29);

// If field n comes next, points `out` at its contents and returns true.
bool optional_field(Reader& r, int n, Reader& out) {
    if (!der::next_is(r, der::context(n)))
        return false;
    out = der::expect(r, der::context(n), "KrbCredInfo field");
    return true;
}

std::vector<TypedData> read_addresses(Reader& r) {
    std::vector<TypedData> list;
    auto seq = der::expect(r, der::Sequence, "caddr");
    while (!seq.at_end()) {
        auto addr = der::expect(seq, der::Sequence, "HostAddress");
        auto type = der::expect(addr, der::context(0), "addr-type");
        auto body = der::expect(addr, der::context(1), "address");
        TypedData item;
        item.type = static_cast<std::uint16_t>(der::int32(type, "addr-type"));
        item.data = der::octets(body, "address");
        list.push_back(std::move(item));
    }
    return list;
}

/*
 * KrbCredInfo ::= SEQUENCE {
 *     key        [0]  EncryptionKey,
 *     prealm     [1]  Realm OPTIONAL,
 *     pname      [2]  PrincipalName OPTIONAL,
 *     flags      [3]  TicketFlags OPTIONAL,
 *     authtime   [4]  KerberosTime OPTIONAL,
 *     starttime  [5]  KerberosTime OPTIONAL,
 *     endtime    [6]  KerberosTime OPTIONAL,
 *     renew-till [7]  KerberosTime OPTIONAL,
 *     srealm     [8]  Realm OPTIONAL,
 *     sname      [9]  PrincipalName OPTIONAL,
 *     caddr      [10] HostAddresses OPTIONAL
 * }
 */
Credential read_info(Reader& list) {
    Credential c;
    auto seq = der::expect(list, der::Sequence, "KrbCredInfo");

    auto key_field = der::expect(seq, der::context(0), "key");
    auto key = der::expect(key_field, der::Sequence, "EncryptionKey");
    auto type = der::expect(key, der::context(0), "keytype");
    c.key.enctype = der::int32(type, "keytype");
    auto value = der::expect(key, der::context(1), "keyvalue");
    c.key.data = der::octets(value, "keyvalue");

    Reader f({});
    if (optional_field(seq, 1, f))
        c.client.realm = der::general_string(f, "prealm");
    if (optional_field(seq, 2, f))
        der::principal_name(f, c.client);
    if (optional_field(seq, 3, f))
        c.flags = der::bits32(f, "flags");
    if (optional_field(seq, 4, f))
        c.times.auth = der::time(f, "authtime");
    if (optional_field(seq, 5, f))
        c.times.start = der::time(f, "starttime");
    if (optional_field(seq, 6, f))
        c.times.end = der::time(f, "endtime");
    if (optional_field(seq, 7, f))
        c.times.renew_till = der::time(f, "renew-till");
    if (optional_field(seq, 8, f))
        c.server.realm = der::general_string(f, "srealm");
    if (optional_field(seq, 9, f))
        der::principal_name(f, c.server);
    if (optional_field(seq, 10, f))
        c.addresses = read_addresses(f);
    return c;
}

void attach_ticket(Entry& e, std::span<const std::uint8_t> raw) {
    auto& c = e.cred;
    c.ticket.assign(raw.begin(), raw.end());
    try {
        c.ticket_info = parse_ticket(raw);
    } catch (const ParseError& err) {
        c.ticket_error = err.what();
        return;
    }
    // srealm and sname may be left out, the ticket has them anyway
    const auto& server = c.ticket_info->server;
    if (c.server.realm.empty())
        c.server.realm = server.realm;
    if (c.server.components.empty()) {
        c.server.components = server.components;
        c.server.name_type = server.name_type;
    }
}

} // namespace

bool looks_like_kirbi(std::span<const std::uint8_t> data) {
    return !data.empty() && data[0] == kKrbCred;
}

/*
 * KRB-CRED ::= [APPLICATION 22] SEQUENCE {
 *     pvno     [0] INTEGER (5),
 *     msg-type [1] INTEGER (22),
 *     tickets  [2] SEQUENCE OF Ticket,
 *     enc-part [3] EncryptedData -- EncKrbCredPart
 * }
 */
Kirbi parse_kirbi(std::span<const std::uint8_t> data) {
    Kirbi k;

    Reader top(data);
    auto app = der::expect(top, kKrbCred, "KRB-CRED");
    auto seq = der::expect(app, der::Sequence, "KRB-CRED sequence");

    auto pvno = der::expect(seq, der::context(0), "pvno");
    auto at = pvno.offset();
    if (der::integer(pvno, "pvno") != 5)
        throw ParseError(at, "protocol version is not 5");
    auto type = der::expect(seq, der::context(1), "msg-type");
    at = type.offset();
    if (der::integer(type, "msg-type") != 22)
        throw ParseError(at, "message type is not KRB-CRED");

    auto tickets_field = der::expect(seq, der::context(2), "tickets");
    auto tickets = der::expect(tickets_field, der::Sequence, "tickets");
    while (!tickets.at_end()) {
        Entry e;
        e.offset = tickets.offset();
        auto raw = der::element(tickets, "Ticket");
        e.size = raw.size();
        e.cred.ticket_only = true;
        attach_ticket(e, raw);
        k.entries.push_back(std::move(e));
    }

    try {
        auto enc_field = der::expect(seq, der::context(3), "enc-part");
        auto enc = der::encrypted_data(enc_field);
        k.enctype = enc.enctype;
        if (k.encrypted())
            return k;

        auto part = der::expect(enc.cipher, kEncKrbCredPart, "EncKrbCredPart");
        auto body = der::expect(part, der::Sequence, "EncKrbCredPart sequence");
        auto info_field = der::expect(body, der::context(0), "ticket-info");
        auto infos = der::expect(info_field, der::Sequence, "ticket-info");
        // the nonce, timestamp and addresses after this aren't interesting

        // tickets[i] goes with ticket-info[i]
        for (auto& e : k.entries) {
            if (infos.at_end())
                throw ParseError(infos.offset(), "more tickets than ticket-info entries");
            auto raw = std::move(e.cred.ticket);
            e.cred = read_info(infos);
            attach_ticket(e, raw);
        }
        if (!infos.at_end())
            throw ParseError(infos.offset(), "more ticket-info entries than tickets");
        if (!top.at_end())
            throw ParseError(top.offset(), "trailing data after KRB-CRED");
    } catch (const ParseError& err) {
        k.error = err;
    }
    return k;
}

} // namespace krbx
