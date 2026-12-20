#pragma once

#include <cstddef>
#include <string_view>

namespace glove::detail {

inline constexpr std::size_t sha256_hex_bytes = 64U;
inline constexpr std::string_view sha256_prefix = "sha256:";

[[nodiscard]] inline auto is_lowercase_hex(char character) noexcept -> bool {
    const auto byte = static_cast<unsigned char>(character);
    return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
}

[[nodiscard]] inline auto valid_hex_sha256(std::string_view value) noexcept -> bool {
    if (value.size() != sha256_hex_bytes) {
        return false;
    }
    for (const char character : value) {
        if (!is_lowercase_hex(character)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] inline auto valid_prefixed_sha256(std::string_view value) noexcept -> bool {
    return value.size() == sha256_prefix.size() + sha256_hex_bytes &&
           value.starts_with(sha256_prefix) && valid_hex_sha256(value.substr(sha256_prefix.size()));
}

} // namespace glove::detail
