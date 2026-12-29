#pragma once

#include "reader.hpp"

#include <chrono>

namespace krbx::der {

// Only the tags that show up in Kerberos messages.
enum Tag : std::uint8_t {
    Integer = 0x02,
    BitString = 0x03,
    OctetString = 0x04,
    GeneralizedTime = 0x18,
    GeneralString = 0x1b,
    Sequence = 0x30,
};

constexpr std::uint8_t application(int n) { return static_cast<std::uint8_t>(0x60 | n); }
constexpr std::uint8_t context(int n) { return static_cast<std::uint8_t>(0xa0 | n); }

inline std::size_t read_length(Reader& r) {
    auto at = r.offset();
    std::size_t first = r.u8("DER length");
    if (first < 0x80)
        return first;
    auto n = first & 0x7f;
    if (n == 0)
        throw ParseError(at, "indefinite length is not allowed in DER");
    if (n > 4)
        throw ParseError(at, "DER length too large");
    std::size_t len = 0;
    while (n--)
        len = len << 8 | r.u8("DER length");
    return len;
}

// Consumes one element and returns a reader over its contents.
inline Reader expect(Reader& r, std::uint8_t tag, const char* what) {
    auto at = r.offset();
    if (r.u8(what) != tag)
        throw ParseError(at, std::string("unexpected tag, wanted ") + what);
    auto len = read_length(r);
    auto start = r.offset();
    return Reader(r.take(len, what), start);
}

// Consumes one element of any type and returns all of it, header included.
inline std::span<const std::uint8_t> element(Reader& r, const char* what) {
    auto all = r.rest();
    r.u8(what);
    r.take(read_length(r), what);
    return all.first(all.size() - r.remaining());
}

inline bool next_is(Reader r, std::uint8_t tag) {
    return !r.at_end() && r.u8("tag") == tag;
}

inline std::int64_t integer(Reader& r, const char* what) {
    auto body = expect(r, Integer, what);
    auto n = body.remaining();
    if (n == 0 || n > 8)
        throw ParseError(body.offset(), std::string(what) + ": bad integer size");
    auto bytes = body.take(n, what);
    // two's complement, start from the sign
    std::uint64_t v = bytes[0] & 0x80 ? ~std::uint64_t{0} : 0;
    for (auto b : bytes)
        v = v << 8 | b;
    return static_cast<std::int64_t>(v);
}

inline std::int32_t int32(Reader& r, const char* what) {
    auto at = r.offset();
    auto v = integer(r, what);
    if (v < INT32_MIN || v > INT32_MAX)
        throw ParseError(at, std::string(what) + ": out of range");
    return static_cast<std::int32_t>(v);
}

inline std::string general_string(Reader& r, const char* what) {
    auto body = expect(r, GeneralString, what);
    auto bytes = body.take(body.remaining(), what);
    return {bytes.begin(), bytes.end()};
}

inline Bytes octets(Reader& r, const char* what) {
    auto bytes = expect(r, OctetString, what).rest();
    return {bytes.begin(), bytes.end()};
}

// First 32 bits of a BIT STRING, bit 0 on top. Missing bits are 0.
inline std::uint32_t bits32(Reader& r, const char* what) {
    auto body = expect(r, BitString, what);
    body.u8(what); // number of unused bits
    std::uint32_t v = 0;
    for (int i = 0; i < 4; i++)
        v = v << 8 | (body.at_end() ? 0u : body.u8(what));
    return v;
}

// KerberosTime is always YYYYMMDDHHMMSSZ.
inline std::int64_t time(Reader& r, const char* what) {
    auto body = expect(r, GeneralizedTime, what);
    auto at = body.offset();
    auto s = body.rest();
    bool ok = s.size() == 15 && s[14] == 'Z';
    for (std::size_t i = 0; ok && i < 14; i++)
        ok = s[i] >= '0' && s[i] <= '9';
    if (!ok)
        throw ParseError(at, std::string(what) + ": bad time format");

    auto num = [&](std::size_t pos, std::size_t len) {
        int v = 0;
        while (len--)
            v = v * 10 + (s[pos++] - '0');
        return v;
    };
    using namespace std::chrono;
    year_month_day date{year{num(0, 4)}, month{static_cast<unsigned>(num(4, 2))},
                        day{static_cast<unsigned>(num(6, 2))}};
    int h = num(8, 2), m = num(10, 2), sec = num(12, 2);
    if (!date.ok() || h > 23 || m > 59 || sec > 60)
        throw ParseError(at, std::string(what) + ": no such time");
    return std::int64_t{sys_days{date}.time_since_epoch().count()} * 86400 + h * 3600 + m * 60 +
           sec;
}

// PrincipalName has no realm, so that part of p is left alone.
inline void principal_name(Reader& r, Principal& p) {
    auto name = expect(r, Sequence, "PrincipalName");
    auto type = expect(name, context(0), "name-type");
    p.name_type = int32(type, "name-type");
    auto strings = expect(name, context(1), "name-string");
    auto list = expect(strings, Sequence, "name-string");
    while (!list.at_end())
        p.components.push_back(general_string(list, "name component"));
}

struct EncryptedData {
    std::int32_t enctype;
    std::optional<std::int64_t> kvno;
    Reader cipher;
};

inline EncryptedData encrypted_data(Reader& r) {
    auto seq = expect(r, Sequence, "EncryptedData");
    auto etype = expect(seq, context(0), "etype");
    auto enctype = int32(etype, "etype");
    std::optional<std::int64_t> kvno;
    if (next_is(seq, context(1))) {
        auto field = expect(seq, context(1), "kvno");
        kvno = integer(field, "kvno");
    }
    auto field = expect(seq, context(2), "cipher");
    return {enctype, kvno, expect(field, OctetString, "cipher")};
}

} // namespace krbx::der
