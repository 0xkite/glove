#pragma once

#include "glove/supervisor/session_plan.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace glove::supervisor::session_plan_detail {

inline constexpr std::size_t max_launch_fields = 256U;
inline constexpr std::size_t max_identifier_bytes = 128U;
inline constexpr std::size_t max_path_grants = 64U;

[[nodiscard]] inline auto valid_identifier(std::string_view value) noexcept -> bool {
    return !value.empty() && value.size() <= max_identifier_bytes &&
           std::ranges::all_of(value, [](unsigned char byte) {
               return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
                      (byte >= '0' && byte <= '9') || byte == '-' || byte == '_' || byte == ':' ||
                      byte == '.';
           });
}

[[nodiscard]] inline auto complete_limits(const resource_limits& limits) noexcept -> bool {
    return limits.cpu_time_ms != 0 && limits.memory_bytes != 0 && limits.pids != 0 &&
           limits.wall_time_ms != 0 && limits.disk_bytes != 0 && limits.terminal_output_bytes != 0;
}

[[nodiscard]] inline auto parse_backend(std::string_view value)
    -> std::expected<sandbox_backend, std::string> {
    if (value == "linux_production") {
        return sandbox_backend::linux_production;
    }
    if (value == "remote_linux_container") {
        return sandbox_backend::remote_linux_container;
    }
    if (value == "apple_container") {
        return sandbox_backend::apple_container;
    }
    if (value == "macos_experimental") {
        return sandbox_backend::macos_experimental;
    }
    return std::unexpected(std::string{"unknown sandbox backend"});
}

[[nodiscard]] inline auto parse_access(std::string_view value)
    -> std::expected<path_access, std::string> {
    if (value == "read") {
        return path_access::read;
    }
    if (value == "ephemeral_write") {
        return path_access::ephemeral_write;
    }
    if (value == "retained_write") {
        return path_access::retained_write;
    }
    if (value == "direct_write") {
        return path_access::direct_write;
    }
    return std::unexpected(std::string{"unknown path access"});
}

[[nodiscard]] inline auto parse_materialization(std::string_view value)
    -> std::expected<path_materialization, std::string> {
    if (value == "bind") {
        return path_materialization::bind;
    }
    if (value == "snapshot") {
        return path_materialization::snapshot;
    }
    if (value == "git_worktree") {
        return path_materialization::git_worktree;
    }
    if (value == "copy") {
        return path_materialization::copy;
    }
    return std::unexpected(std::string{"unknown path materialization"});
}

[[nodiscard]] inline auto contains(const std::vector<std::string>& values, std::string_view value)
    -> bool {
    return std::ranges::find(values, value) != values.end();
}

class launch_template_encoder {
public:
    void append_u8(std::uint8_t value) { bytes_.push_back(value); }

    void append_u32(std::uint32_t value) {
        for (const unsigned int shift : {24U, 16U, 8U, 0U}) {
            bytes_.push_back(static_cast<unsigned char>(value >> shift));
        }
    }

    void append_u64(std::uint64_t value) {
        for (const unsigned int shift : {56U, 48U, 40U, 32U, 24U, 16U, 8U, 0U}) {
            bytes_.push_back(static_cast<unsigned char>(value >> shift));
        }
    }

    void append_string(std::string_view value) {
        append_u32(static_cast<std::uint32_t>(value.size()));
        bytes_.insert(bytes_.end(), value.begin(), value.end());
    }

    [[nodiscard]] auto bytes() const noexcept -> std::span<const unsigned char> { return bytes_; }

private:
    std::vector<unsigned char> bytes_;
};

[[nodiscard]] auto
path_within(const std::filesystem::path& candidate, const std::filesystem::path& root) -> bool;

[[nodiscard]] auto codex_exec_managed_argument_offset(
    const std::filesystem::path& executable, const std::vector<std::string>& arguments
) -> std::expected<std::size_t, std::string>;

} // namespace glove::supervisor::session_plan_detail
