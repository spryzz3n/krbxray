#include <krbxray/ticket.hpp>

#include "der.hpp"

namespace krbx {

/*
 * Ticket ::= [APPLICATION 1] SEQUENCE {
 *     tkt-vno  [0] INTEGER (5),
 *     realm    [1] Realm,
 *     sname    [2] PrincipalName,
 *     enc-part [3] EncryptedData
 * }
 */
TicketInfo parse_ticket(std::span<const std::uint8_t> data) {
    TicketInfo info;

    Reader top(data);
    auto app = der::expect(top, der::application(1), "Ticket");
    if (!top.at_end())
        throw ParseError(top.offset(), "trailing data after Ticket");
    auto seq = der::expect(app, der::Sequence, "Ticket sequence");

    auto vno = der::expect(seq, der::context(0), "tkt-vno");
    auto vno_at = vno.offset();
    if (der::integer(vno, "tkt-vno") != 5)
        throw ParseError(vno_at, "ticket version is not 5");

    auto realm = der::expect(seq, der::context(1), "realm");
    info.server.realm = der::general_string(realm, "realm");

    auto sname = der::expect(seq, der::context(2), "sname");
    der::principal_name(sname, info.server);

    auto enc_part = der::expect(seq, der::context(3), "enc-part");
    auto enc = der::encrypted_data(enc_part);
    info.enctype = enc.enctype;
    info.kvno = enc.kvno;
    info.cipher = {enc.cipher.rest().begin(), enc.cipher.rest().end()};
    info.cipher_size = info.cipher.size();

    return info;
}

} // namespace krbx
