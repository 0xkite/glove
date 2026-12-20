#include "glove/container/digest.hpp"
#include "glove/supervisor/native_skill_runtime_adapter.hpp"
#include "glove/supervisor/session_plan.hpp"

#include "session_plan_launch_detail.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace glove::supervisor {

namespace {

constexpr std::size_t max_launch_string_bytes = std::size_t{64} * 1024U;
constexpr std::size_t max_launch_path_bytes = 4'096U;
using session_plan_detail::max_launch_fields;

auto valid_launch_string(std::string_view value) -> bool {
    return !value.empty() && value.size() <= max_launch_string_bytes &&
           value.find('\0') == std::string_view::npos;
}

auto valid_launch_path(std::string_view raw) -> bool {
    const std::filesystem::path path{raw};
    return !raw.empty() && raw.size() <= max_launch_path_bytes &&
           raw.find('\0') == std::string_view::npos && path.is_absolute() &&
           path != path.root_path() && path.lexically_normal() == path;
}

auto valid_environment_name(std::string_view name) -> bool {
    if (name.empty()) {
        return false;
    }
    const char first = name.front();
    const bool valid_first =
        (first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_';
    if (!valid_first) {
        return false;
    }
    return std::ranges::all_of(name.substr(1), [](unsigned char byte) {
        return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') ||
               (byte >= '0' && byte <= '9') || byte == '_';
    });
}

auto validate_runtime_launch_template_impl(const runtime_launch_template& launch)
    -> std::expected<void, std::string> {
    using session_plan_detail::path_within;
    const auto discovered_adapter = native_skill_runtime_adapter_for(launch.runtime_discovery);
    if (launch.runtime_discovery.empty()) {
        if (!valid_launch_path(launch.executable_path)) {
            return std::unexpected(
                std::string{"launch.executable_path must be a canonical absolute non-root path"}
            );
        }
        if (!launch.executable_search_paths.empty()) {
            return std::unexpected(
                std::string{"launch.executable_search_paths requires launch.runtime_discovery"}
            );
        }
    } else {
        if (!discovered_adapter) {
            return std::unexpected(
                "launch.runtime_discovery is unsupported: " + launch.runtime_discovery
            );
        }
        if (!launch.executable_path.empty()) {
            return std::unexpected(
                std::string{
                    "launch.executable_path must be empty when launch.runtime_discovery is set"
                }
            );
        }
        if (launch.executable_search_paths.empty()) {
            return std::unexpected(
                std::string{
                    "launch.executable_search_paths must contain at least one explicit directory"
                }
            );
        }
    }
    if (launch.arguments.size() > max_launch_fields) {
        return std::unexpected(std::string{"launch.arguments exceeds 256 entries"});
    }
    if (launch.environment.size() > max_launch_fields) {
        return std::unexpected(std::string{"launch.environment exceeds 256 entries"});
    }
    if (launch.read_only_paths.size() > max_launch_fields) {
        return std::unexpected(std::string{"launch.read_only_paths exceeds 256 entries"});
    }
    if (launch.executable_search_paths.size() > max_launch_fields) {
        return std::unexpected(std::string{"launch.executable_search_paths exceeds 256 entries"});
    }
    for (std::size_t index = 0; index < launch.arguments.size(); ++index) {
        if (!valid_launch_string(launch.arguments[index])) {
            return std::unexpected(
                "launch.arguments[" + std::to_string(index) + "] is empty or exceeds 64 KiB"
            );
        }
    }

    std::set<std::string> environment_names;
    std::string_view previous;
    for (std::size_t index = 0; index < launch.environment.size(); ++index) {
        const auto& entry = launch.environment[index];
        if (!valid_launch_string(entry)) {
            return std::unexpected(
                "launch.environment[" + std::to_string(index) + "] is empty or exceeds 64 KiB"
            );
        }
        const auto separator = entry.find('=');
        if (separator == std::string::npos) {
            return std::unexpected(
                "launch.environment[" + std::to_string(index) + "] must be NAME=VALUE"
            );
        }
        const std::string_view name{entry.data(), separator};
        if (!valid_environment_name(name)) {
            return std::unexpected(
                "launch.environment[" + std::to_string(index) + "] has an invalid name"
            );
        }
        if (!environment_names.emplace(name).second) {
            return std::unexpected(
                "launch.environment[" + std::to_string(index) + "] duplicates " + std::string{name}
            );
        }
        if (!previous.empty() && previous >= entry) {
            return std::unexpected(
                "launch.environment[" + std::to_string(index) +
                "] is not in strictly increasing byte order"
            );
        }
        previous = entry;
    }
    std::vector<std::filesystem::path> paths;
    paths.reserve(launch.read_only_paths.size());
    for (std::size_t index = 0; index < launch.read_only_paths.size(); ++index) {
        const auto& raw = launch.read_only_paths[index];
        const std::filesystem::path path{raw};
        if (!valid_launch_path(raw)) {
            return std::unexpected(
                "launch.read_only_paths[" + std::to_string(index) +
                "] must be a canonical absolute non-root path"
            );
        }
        // A package/interpreter closure may contain the pinned executable.
        // The Linux composer layers the executable descriptor after these
        // read-only roots, preserving its separately committed identity.
        if (std::ranges::any_of(paths, [&](const auto& existing) {
                return path_within(path, existing) || path_within(existing, path);
            })) {
            return std::unexpected(
                "launch.read_only_paths[" + std::to_string(index) +
                "] duplicates or overlaps an earlier entry"
            );
        }
        paths.push_back(path);
    }
    std::vector<std::filesystem::path> search_paths;
    search_paths.reserve(launch.executable_search_paths.size());
    for (std::size_t index = 0; index < launch.executable_search_paths.size(); ++index) {
        const auto& raw = launch.executable_search_paths[index];
        const std::filesystem::path path{raw};
        if (!valid_launch_path(raw)) {
            return std::unexpected(
                "launch.executable_search_paths[" + std::to_string(index) +
                "] must be a canonical absolute non-root path"
            );
        }
        if (std::ranges::any_of(search_paths, [&](const auto& existing) {
                return path_within(path, existing) || path_within(existing, path);
            })) {
            return std::unexpected(
                "launch.executable_search_paths[" + std::to_string(index) +
                "] duplicates or overlaps an earlier entry"
            );
        }
        search_paths.push_back(path);
    }
    return {};
}

} // namespace

namespace session_plan_detail {

auto path_within(const std::filesystem::path& candidate, const std::filesystem::path& root)
    -> bool {
    const auto mismatch =
        std::mismatch(root.begin(), root.end(), candidate.begin(), candidate.end());
    return mismatch.first == root.end();
}

auto codex_exec_managed_argument_offset(
    const std::filesystem::path& executable, const std::vector<std::string>& arguments
) -> std::expected<std::size_t, std::string> {
    std::size_t index = 0;
    if (executable.filename() == "node") {
        if (arguments.empty()) {
            return std::unexpected(std::string{"Codex Node wrapper has no script"});
        }
        const std::filesystem::path wrapper{arguments.front()};
        if (!wrapper.is_absolute() || wrapper.filename() != "codex.js") {
            return std::unexpected(std::string{"Codex Node wrapper script is not owner-bound"});
        }
        index = 1;
    }
    if (index + 1U == arguments.size() && arguments[index] == "--version") {
        return arguments.size();
    }
    constexpr std::array<std::string_view, 3> global_flags = {
        "--no-alt-screen", "--oss", "--search"
    };
    constexpr std::array<std::string_view, 17> global_options = {
        "--add-dir",
        "--ask-for-approval",
        "--cd",
        "--config",
        "--disable",
        "--enable",
        "--image",
        "--local-provider",
        "--model",
        "--profile",
        "--sandbox",
        "-C",
        "-a",
        "-c",
        "-m",
        "-p",
        "-s",
    };
    const auto reject_later_exec =
        [&](std::size_t exec_index) -> std::expected<std::size_t, std::string> {
        for (std::size_t pos = exec_index + 1U; pos < arguments.size(); ++pos) {
            if (arguments[pos] == "exec") {
                return std::unexpected(std::string{"Codex launch contains a later literal exec"});
            }
        }
        return exec_index + 1U;
    };

    while (index < arguments.size()) {
        const std::string_view token = arguments[index];
        if (token == "exec") {
            return reject_later_exec(index);
        }
        if (token == "--") {
            return std::unexpected(
                std::string{"Codex end-of-options delimiter precedes the exec subcommand"}
            );
        }
        if (std::ranges::find(global_flags, token) != global_flags.end()) {
            ++index;
            continue;
        }

        bool consumed_option = false;
        for (const auto option : global_options) {
            if (token == option) {
                if (index + 1U >= arguments.size()) {
                    return std::unexpected(
                        std::string{"Codex global option requires a value: "} + std::string{option}
                    );
                }
                if (arguments[index + 1U] == "exec") {
                    return std::unexpected(
                        std::string{"Codex global option value cannot be literal exec"}
                    );
                }
                index += 2U;
                consumed_option = true;
                break;
            }
            if (option.starts_with("--") && token.starts_with(option) &&
                token.size() > option.size() && token[option.size()] == '=') {
                const auto value = token.substr(option.size() + 1U);
                if (value.empty() || value == "exec") {
                    return std::unexpected(std::string{"Codex global option value is invalid"});
                }
                ++index;
                consumed_option = true;
                break;
            }
        }
        if (!consumed_option) {
            return std::unexpected(
                std::string{"Codex launch has an unsupported token before exec: "} +
                std::string{token}
            );
        }
    }
    return std::unexpected(std::string{"Codex launch has no exec subcommand"});
}

} // namespace session_plan_detail

auto validate_runtime_launch_template(const runtime_launch_template& launch) -> result<void> {
    return validate_runtime_launch_template_impl(launch);
}

auto runtime_launch_template_digest(const runtime_launch_template& launch) -> result<std::string> {
    if (auto valid = validate_runtime_launch_template_impl(launch); !valid) {
        return std::unexpected(valid.error());
    }
    session_plan_detail::launch_template_encoder encoder;
    encoder.append_string("glove.runtime-launch-template");
    // Preserve v1 commitments for existing pinned policies. Discovery has a
    // separate version so its search surface is committed explicitly.
    encoder.append_u8(launch.runtime_discovery.empty() ? std::uint8_t{1} : std::uint8_t{2});
    if (!launch.runtime_discovery.empty()) {
        encoder.append_string(launch.runtime_discovery);
        encoder.append_u32(static_cast<std::uint32_t>(launch.executable_search_paths.size()));
        for (const auto& path : launch.executable_search_paths) {
            encoder.append_string(path);
        }
    }
    encoder.append_string(launch.executable_path);
    encoder.append_u32(static_cast<std::uint32_t>(launch.arguments.size()));
    for (const auto& argument : launch.arguments) {
        encoder.append_string(argument);
    }
    encoder.append_u32(static_cast<std::uint32_t>(launch.environment.size()));
    for (const auto& environment : launch.environment) {
        encoder.append_string(environment);
    }
    encoder.append_u32(static_cast<std::uint32_t>(launch.read_only_paths.size()));
    for (const auto& path : launch.read_only_paths) {
        encoder.append_string(path);
    }
    return container::sha256_hex(encoder.bytes());
}

auto resolve_runtime_executable(const runtime_launch_template& launch) -> result<std::string> {
    if (auto valid = validate_runtime_launch_template_impl(launch); !valid) {
        return std::unexpected(valid.error());
    }
    if (launch.runtime_discovery.empty()) {
        return launch.executable_path;
    }
    // This name is adapter-owned. It is not supplied by the Sage plan or
    // arbitrary policy data, and the final resolved file is identity-pinned by
    // managed launch binding before it is executed.
    const auto adapter = native_skill_runtime_adapter_for(launch.runtime_discovery);
    if (!adapter) {
        return std::unexpected(std::string{"runtime discovery adapter is unavailable"});
    }
    // Discovery is intentionally never delegated to the inherited PATH. Every
    // directory is an explicit, digest-bound operator policy value.
    std::vector<std::string> diagnostics;
    diagnostics.reserve(launch.executable_search_paths.size());
    for (const auto& configured_root : launch.executable_search_paths) {
        const auto failure = [&](std::string reason) {
            diagnostics.push_back(configured_root + ": " + std::move(reason));
        };
        std::error_code error;
        const auto root = std::filesystem::canonical(configured_root, error);
        if (error) {
            failure("cannot canonicalize directory (" + error.message() + ")");
            continue;
        }
        if (!std::filesystem::is_directory(root, error) || error) {
            failure(
                error ? "cannot inspect directory (" + error.message() + ")" : "is not a directory"
            );
            continue;
        }
        // All path components must be controlled by the service account (or
        // root) and may not be writable by another principal. A root-owned
        // sticky directory such as /tmp is safe as an ancestor: an unprivileged
        // user cannot rename this service-owned child from it.
        bool trusted = true;
        for (auto current = root;; current = current.parent_path()) {
            struct stat directory_status{};
            if (::stat(current.c_str(), &directory_status) != 0 ||
                !S_ISDIR(directory_status.st_mode)) {
                failure("cannot inspect trusted ancestor " + current.string());
                trusted = false;
                break;
            }
            if (directory_status.st_uid != 0 && directory_status.st_uid != ::geteuid()) {
                failure(
                    "ancestor " + current.string() + " is not owned by root or the service user"
                );
                trusted = false;
                break;
            }
            const bool writable_by_other = (directory_status.st_mode & (S_IWGRP | S_IWOTH)) != 0;
            const bool root_owned_sticky =
                directory_status.st_uid == 0 && (directory_status.st_mode & S_ISVTX) != 0;
            if (writable_by_other && !root_owned_sticky) {
                failure("ancestor " + current.string() + " is writable by another principal");
                trusted = false;
                break;
            }
            if (current == current.root_path()) {
                break;
            }
        }
        if (!trusted) {
            continue;
        }
        const std::filesystem::path candidate = root / adapter->executable_name;
        const auto status = std::filesystem::status(candidate, error);
        if (error) {
            failure(
                "cannot inspect expected executable " + candidate.string() + " (" +
                error.message() + ")"
            );
            continue;
        }
        if (!std::filesystem::is_regular_file(status)) {
            failure("expected executable is not a regular file: " + candidate.string());
            continue;
        }
        const auto permissions = status.permissions();
        if ((permissions &
             (std::filesystem::perms::owner_exec | std::filesystem::perms::group_exec |
              std::filesystem::perms::others_exec)) == std::filesystem::perms::none) {
            failure("expected executable is not executable: " + candidate.string());
            continue;
        }
        const auto resolved = std::filesystem::canonical(candidate, error);
        if (!error && valid_launch_path(resolved.string())) {
            return resolved.string();
        }
        failure(
            error ? "cannot canonicalize executable (" + error.message() + ")"
                  : "resolved executable path is invalid"
        );
    }
    std::string message =
        std::string{"operator-installed "} + adapter->runtime_id + " executable is unavailable";
    if (!diagnostics.empty()) {
        message.append(": ");
        for (std::size_t index = 0; index < diagnostics.size(); ++index) {
            if (index != 0) {
                message.append("; ");
            }
            message.append(diagnostics[index]);
        }
    }
    return std::unexpected(std::move(message));
}

} // namespace glove::supervisor
