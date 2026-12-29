#pragma once

#include <krbxray/credential.hpp>
#include <krbxray/error.hpp>

#include <span>

namespace krbx {

// Bounds-checked big-endian cursor.
class Reader {
public:
    explicit Reader(std::span<const std::uint8_t> data, std::size_t base = 0)
        : data_(data), base_(base) {}

    std::size_t offset() const { return base_ + pos_; }
    std::size_t remaining() const { return data_.size() - pos_; }
    std::span<const std::uint8_t> rest() const { return data_.subspan(pos_); }
    bool at_end() const { return remaining() == 0; }

    std::span<const std::uint8_t> take(std::size_t n, const char* what) {
        if (n > remaining()) {
            throw ParseError(offset(), std::string(what) + ": need " + std::to_string(n) +
                                           " bytes, " + std::to_string(remaining()) + " left");
        }
        auto out = data_.subspan(pos_, n);
        pos_ += n;
        return out;
    }

    std::uint8_t u8(const char* what) { return take(1, what)[0]; }

    std::uint16_t u16(const char* what) {
        auto b = take(2, what);
        return static_cast<std::uint16_t>(b[0] << 8 | b[1]);
    }

    std::uint32_t u32(const char* what) {
        auto b = take(4, what);
        return std::uint32_t{b[0]} << 24 | std::uint32_t{b[1]} << 16 |
               std::uint32_t{b[2]} << 8 | b[3];
    }

    // 32-bit length followed by that many bytes
    std::span<const std::uint8_t> counted(const char* what) { return take(u32(what), what); }

private:
    std::span<const std::uint8_t> data_;
    std::size_t base_;
    std::size_t pos_ = 0;
};

} // namespace krbx
