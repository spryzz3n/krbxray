#pragma once

// SHA-1 and MD5, HMAC and RC4. SHA-2 is in sha2.hpp.

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

namespace krbx::crypto {

using Bytes = std::vector<std::uint8_t>;

class Sha1 {
public:
    static constexpr std::size_t size = 20;
    static constexpr std::size_t block_size = 64;
    void update(std::span<const std::uint8_t> data);
    std::array<std::uint8_t, size> finish();
    static std::array<std::uint8_t, size> hash(std::span<const std::uint8_t> d) {
        Sha1 h;
        h.update(d);
        return h.finish();
    }

private:
    void block(const std::uint8_t* p);
    std::uint32_t h_[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    std::uint8_t buf_[64];
    std::uint64_t len_ = 0;
};

class Md5 {
public:
    static constexpr std::size_t size = 16;
    static constexpr std::size_t block_size = 64;
    void update(std::span<const std::uint8_t> data);
    std::array<std::uint8_t, size> finish();
    static std::array<std::uint8_t, size> hash(std::span<const std::uint8_t> d) {
        Md5 h;
        h.update(d);
        return h.finish();
    }

private:
    void block(const std::uint8_t* p);
    std::uint32_t h_[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    std::uint8_t buf_[64];
    std::uint64_t len_ = 0;
};

// HMAC over any of our hashes.
template <typename Hash>
std::array<std::uint8_t, Hash::size> hmac(std::span<const std::uint8_t> key,
                                          std::span<const std::uint8_t> msg) {
    constexpr auto block = Hash::block_size;
    std::uint8_t k[block] = {};
    if (key.size() > block) {
        auto d = Hash::hash(key);
        std::memcpy(k, d.data(), d.size());
    } else if (!key.empty()) {
        std::memcpy(k, key.data(), key.size());
    }
    std::uint8_t ipad[block], opad[block];
    for (std::size_t i = 0; i < block; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    Hash inner;
    inner.update(ipad);
    inner.update(msg);
    auto in = inner.finish();
    Hash outer;
    outer.update(opad);
    outer.update(in);
    return outer.finish();
}

inline Bytes rc4(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
    std::uint8_t s[256];
    for (int i = 0; i < 256; i++)
        s[i] = static_cast<std::uint8_t>(i);
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + s[i] + key[i % key.size()]) & 0xff;
        std::swap(s[i], s[j]);
    }
    Bytes out(data.size());
    int a = 0, b = 0;
    for (std::size_t n = 0; n < data.size(); n++) {
        a = (a + 1) & 0xff;
        b = (b + s[a]) & 0xff;
        std::swap(s[a], s[b]);
        out[n] = data[n] ^ s[(s[a] + s[b]) & 0xff];
    }
    return out;
}

} // namespace krbx::crypto
