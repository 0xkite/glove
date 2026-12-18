#pragma once

#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace glove::run::detail {

// Host-owned OpenCode locations that decide which key is shared and where it
// is sent. `guarded_paths` must not overlap any writable mount of the launch.
struct opencode_host_paths {
    std::filesystem::path home;
    std::filesystem::path config_dir;
    std::filesystem::path config_file;
    std::filesystem::path data_dir;
    std::filesystem::path credential_db;
    std::filesystem::path binary;
    std::vector<std::filesystem::path> guarded_paths;
    bool config_is_jsonc = false;
};

// Resolve the host OpenCode config/data/binary locations from the invoking
// user's HOME and XDG variables, without reading credential contents.
[[nodiscard]] auto resolve_opencode_host_paths(const std::filesystem::path& home)
    -> std::expected<opencode_host_paths, std::string>;

// Host `opencode.json` (bounded, owned by the effective user). Empty when the
// file does not exist. A host `opencode.jsonc` is refused until JSONC input is
// supported, because OpenCode would prefer it and Glove cannot pin its origin.
[[nodiscard]] auto read_opencode_host_config(const opencode_host_paths& paths)
    -> std::expected<std::string, std::string>;

// Decompressed provider catalog from OpenCode's local state database
// (`models-dev:*:catalog` in its `kv` table). Returns an empty string when the
// cache or a host helper is unavailable: callers then need an explicit host
// config baseURL and package, or fail closed.
[[nodiscard]] auto read_opencode_host_catalog(const opencode_host_paths& paths) -> std::string;

// Run the host client's supported export interface for exactly one provider:
// `opencode auth export <provider>`. The secret output is returned in memory
// only; failures name the provider and never echo stdout/stderr.
[[nodiscard]] auto
read_opencode_host_auth_export(const opencode_host_paths& paths, std::string_view provider)
    -> std::expected<std::string, std::string>;

// Merge one mediated provider entry into the private guest HOME's OpenCode
// config (creating the file only under that HOME). The guest entry gets the
// loopback base URL and the API-key variable names; the real key never appears.
[[nodiscard]] auto stage_opencode_shared_provider(
    const std::filesystem::path& guest_home,
    std::string_view provider,
    const std::vector<std::string>& key_environment_variables,
    std::string_view base_url
) -> std::expected<std::filesystem::path, std::string>;

} // namespace glove::run::detail
