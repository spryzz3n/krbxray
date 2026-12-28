#pragma once

#include <krbxray/credential.hpp>

#include <string>
#include <vector>

namespace krbx {

// user/instance@REALM, quoted the same way as krb5_unparse_name().
// The result can still hold arbitrary bytes from the file.
std::string to_string(const Principal& p);

std::string enctype_name(std::int32_t enctype);

// Letters as printed by klist -f.
std::string flag_letters(std::uint32_t flags);
std::vector<std::string> flag_names(std::uint32_t flags);

} // namespace krbx
