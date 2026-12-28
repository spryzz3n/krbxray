#include <krbxray/names.hpp>

namespace krbx {
namespace {

struct Flag {
    std::uint32_t bit;
    char letter; // 0 if klist has no letter for it
    const char* name;
};

// RFC 4120 numbers bits from the top, so bit 1 (forwardable) is 0x40000000.
constexpr Flag kFlags[] = {
    {0x40000000, 'F', "forwardable"},
    {0x20000000, 'f', "forwarded"},
    {0x10000000, 'P', "proxiable"},
    {0x08000000, 'p', "proxy"},
    {0x04000000, 'D', "may-postdate"},
    {0x02000000, 'd', "postdated"},
    {0x01000000, 'i', "invalid"},
    {0x00800000, 'R', "renewable"},
    {0x00400000, 'I', "initial"},
    {0x00100000, 'H', "hw-authent"},
    {0x00200000, 'A', "pre-authent"},
    {0x00080000, 'T', "transited-policy-checked"},
    {0x00040000, 'O', "ok-as-delegate"},
    {0x00010000, 0, "enc-pa-rep"},
    {0x00008000, 'a', "anonymous"},
};

void append_quoted(std::string& out, const std::string& s) {
    for (char c : s) {
        switch (c) {
        case '/':
        case '@':
        case '\\':
            out += '\\';
            out += c;
            break;
        case '\n': out += "\\n"; break;
        case '\t': out += "\\t"; break;
        case '\b': out += "\\b"; break;
        case '\0': out += "\\0"; break;
        default: out += c;
        }
    }
}

} // namespace

std::string to_string(const Principal& p) {
    std::string out;
    for (std::size_t i = 0; i < p.components.size(); i++) {
        if (i)
            out += '/';
        append_quoted(out, p.components[i]);
    }
    out += '@';
    append_quoted(out, p.realm);
    return out;
}

std::string enctype_name(std::int32_t enctype) {
    switch (enctype) {
    case 1: return "des-cbc-crc";
    case 2: return "des-cbc-md4";
    case 3: return "des-cbc-md5";
    case 16: return "des3-cbc-sha1";
    case 17: return "aes128-cts-hmac-sha1-96";
    case 18: return "aes256-cts-hmac-sha1-96";
    case 19: return "aes128-cts-hmac-sha256-128";
    case 20: return "aes256-cts-hmac-sha384-192";
    case 23: return "arcfour-hmac";
    case 24: return "arcfour-hmac-exp";
    case 25: return "camellia128-cts-cmac";
    case 26: return "camellia256-cts-cmac";
    }
    return "etype " + std::to_string(enctype);
}

std::string flag_letters(std::uint32_t flags) {
    std::string out;
    for (const auto& f : kFlags)
        if (f.letter && (flags & f.bit))
            out += f.letter;
    return out;
}

std::vector<std::string> flag_names(std::uint32_t flags) {
    std::vector<std::string> out;
    for (const auto& f : kFlags)
        if (flags & f.bit)
            out.push_back(f.name);
    return out;
}

} // namespace krbx
