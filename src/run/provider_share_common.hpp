#pragma once

// Helpers shared by the harness credential adapters (Pi and OpenCode). The
// endpoint is harness-agnostic: both adapters resolve one HTTPS origin, the
// exact route paths of the provider's wire protocol, and one host API key from
// the harness's own data.

#include <glaze/glaze.hpp>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>

namespace glove::run::detail {

inline constexpr std::size_t max_provider_config_bytes = 4U * 1024U * 1024U;
inline constexpr std::size_t max_provider_catalog_bytes = 32U * 1024U * 1024U;
inline constexpr std::size_t max_provider_secret_bytes = 8192U;

inline auto
parse_provider_json_limit(std::string_view json, std::string_view what, std::size_t limit)
    -> std::expected<glz::generic, std::string> {
    if (json.size() > limit) {
        return std::unexpected(std::string{what} + " exceeds the configuration size limit");
    }
    const auto first = json.find_first_not_of(" \t\r\n");
    std::string buffer{first == std::string_view::npos ? std::string_view{"null"} : json};
    glz::generic parsed{};
    if (const auto error = glz::read_json(parsed, buffer); error) {
        return std::unexpected(std::string{what} + " is not valid JSON");
    }
    return parsed;
}

inline auto parse_provider_json(std::string_view json, std::string_view what)
    -> std::expected<glz::generic, std::string> {
    return parse_provider_json_limit(json, what, max_provider_config_bytes);
}

inline auto parse_provider_object(std::string_view json, std::string_view what)
    -> std::expected<glz::generic, std::string> {
    if (json.find_first_not_of(" \t\r\n") == std::string_view::npos) {
        json = "{}";
    }
    auto parsed = parse_provider_json(json, what);
    if (!parsed) {
        if (parsed.error().find("exceeds the configuration size limit") != std::string::npos) {
            return std::unexpected(parsed.error());
        }
        return std::unexpected(std::string{what} + " is not a JSON object");
    }
    if (!parsed->is_object()) {
        return std::unexpected(std::string{what} + " is not a JSON object");
    }
    return parsed;
}

inline auto json_string_field(const glz::generic::object_t& object, std::string_view key)
    -> std::optional<std::string> {
    const auto found = object.find(key);
    if (found == object.end() || !found->second.is_string()) {
        return std::nullopt;
    }
    return found->second.get_string();
}

inline auto json_object_field(const glz::generic::object_t& object, std::string_view key)
    -> const glz::generic::object_t* {
    const auto found = object.find(key);
    if (found == object.end() || !found->second.is_object()) {
        return nullptr;
    }
    return &found->second.get_object();
}

inline auto json_string_array_field(const glz::generic::object_t& object, std::string_view key)
    -> std::vector<std::string> {
    std::vector<std::string> out;
    const auto found = object.find(key);
    if (found == object.end() || !found->second.is_array()) {
        return out;
    }
    for (const auto& item : found->second.get_array()) {
        if (item.is_string()) {
            out.push_back(item.get_string());
        }
    }
    return out;
}

struct provider_upstream {
    std::string host;
    std::uint16_t port = 443;
    std::string path;

    auto operator<=>(const provider_upstream&) const = default;
};

inline auto is_loopback_provider_host(std::string_view host) -> bool {
    return host == "localhost" || host.ends_with(".localhost") || host.starts_with("127.") ||
           host == "0.0.0.0";
}

// HTTPS only; a host name of [a-z0-9.-] with at least one dot; an optional
// numeric port; a path of non-empty, non-dot segments. Anything a client or an
// upstream could read differently (templates, userinfo, query, fragment,
// backslash, whitespace, controls) is refused rather than normalised.
inline auto parse_provider_base_url(std::string_view url)
    -> std::expected<provider_upstream, std::string> {
    constexpr std::string_view scheme = "https://";
    if (!url.starts_with(scheme)) {
        return std::unexpected(std::string{"base URL is not https"});
    }
    for (const char ch : url) {
        const auto byte = static_cast<unsigned char>(ch);
        if (byte <= 0x20U || byte >= 0x7FU || ch == '{' || ch == '}' || ch == '@' || ch == '?' ||
            ch == '#' || ch == '\\' || ch == '%') {
            return std::unexpected(std::string{"base URL is templated or ambiguous"});
        }
    }
    const auto rest = url.substr(scheme.size());
    const auto slash = rest.find('/');
    const auto authority = rest.substr(0, slash);
    std::string_view path =
        slash == std::string_view::npos ? std::string_view{} : rest.substr(slash);
    provider_upstream out;
    const auto colon = authority.find(':');
    std::string host{authority.substr(0, colon)};
    std::ranges::transform(host, host.begin(), [](char c) {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    });
    // A DNS name: dotted, no trailing dot, and a top-level label with a
    // letter, which excludes dotted-decimal, hex, and octal IPv4 forms.
    const auto top_label = host.substr(host.rfind('.') + 1);
    if (host.empty() || host.find('.') == std::string::npos || host.ends_with('.') ||
        host.starts_with('.') || host.find("..") != std::string::npos ||
        !std::ranges::any_of(top_label, [](char c) { return c >= 'a' && c <= 'z'; }) ||
        !std::ranges::all_of(host, [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
        })) {
        return std::unexpected(std::string{"base URL host is not a DNS name"});
    }
    if (is_loopback_provider_host(host)) {
        return std::unexpected(
            std::string{"base URL is loopback; a local provider needs no shared credential"}
        );
    }
    if (colon != std::string_view::npos) {
        const auto digits = authority.substr(colon + 1);
        unsigned value = 0;
        const auto* end = digits.data() + digits.size();
        const auto [ptr, ec] = std::from_chars(digits.data(), end, value);
        if (digits.empty() || ec != std::errc{} || ptr != end || value == 0 || value > 65535) {
            return std::unexpected(std::string{"base URL port is invalid"});
        }
        out.port = static_cast<std::uint16_t>(value);
    }
    while (path.ends_with('/')) {
        path.remove_suffix(1);
    }
    std::size_t start = 0;
    while (start < path.size()) {
        const auto next = path.find('/', start + 1);
        const auto segment =
            path.substr(start + 1, next == std::string_view::npos ? next : next - start - 1);
        if (segment.empty() || segment == "." || segment == "..") {
            return std::unexpected(std::string{"base URL path has an empty or dot segment"});
        }
        start = next == std::string_view::npos ? path.size() : next;
    }
    out.host = std::move(host);
    out.path = std::string{path};
    return out;
}

// An environment variable name OpenCode may read for an API key.
inline auto valid_provider_env_name(std::string_view name) -> bool {
    if (name.empty() || name.size() > 64) {
        return false;
    }
    const auto first = name.front();
    if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_')) {
        return false;
    }
    return std::ranges::all_of(name, [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
               c == '_';
    });
}

inline auto checked_provider_secret_value(std::string value, std::string_view label)
    -> std::expected<std::string, std::string> {
    if (value.empty() || value.size() > max_provider_secret_bytes ||
        !std::ranges::all_of(value, [](char c) {
            const auto byte = static_cast<unsigned char>(c);
            return byte > 0x20U && byte < 0x7FU;
        })) {
        return std::unexpected(
            "the API key for " + std::string{label} +
            " is empty, too long, or contains whitespace or control bytes"
        );
    }
    return value;
}

} // namespace glove::run::detail
