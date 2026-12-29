#pragma once

#include <cstddef>
#include <stdexcept>
#include <string>

namespace krbx {

// offset is relative to the start of whatever buffer was being parsed.
class ParseError : public std::runtime_error {
public:
    ParseError(std::size_t offset, const std::string& what)
        : std::runtime_error(what), offset_(offset) {}

    std::size_t offset() const noexcept { return offset_; }

private:
    std::size_t offset_;
};

} // namespace krbx
