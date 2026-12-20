#pragma once

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace glove::detail {

struct transparent_string_hash {
    using is_transparent = void;

    [[nodiscard]] auto operator()(std::string_view value) const noexcept -> std::size_t {
        return std::hash<std::string_view>{}(value);
    }

    [[nodiscard]] auto operator()(const std::string& value) const noexcept -> std::size_t {
        return std::hash<std::string_view>{}(value);
    }
};

template<typename Value>
using transparent_string_map =
    std::unordered_map<std::string, Value, transparent_string_hash, std::equal_to<>>;

using transparent_string_set =
    std::unordered_set<std::string, transparent_string_hash, std::equal_to<>>;

} // namespace glove::detail
