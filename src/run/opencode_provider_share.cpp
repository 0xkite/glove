#include "glove/run/opencode_provider_share.hpp"

#include "glove/run/pi_host_config.hpp"

#include "provider_share_common.hpp"

#include <glaze/glaze.hpp>

#include <array>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace glove::run {

namespace {

using detail::json_object_field;
using detail::json_string_array_field;
using detail::json_string_field;

// Reviewed route rows keyed by OpenCode's wire-adapter package, relative to
// the provider's base path. Keyed by the client's package, never by provider
// id; a package absent here cannot be shared. There is no catch-all row.
struct package_route_row {
    std::string_view package;
    std::string_view route;
};

constexpr std::array<package_route_row, 7> package_routes{{
    {"@opencode/ai/providers/openai-compatible", "/chat/completions"},
    {"@opencode/ai/providers/openai-compatible/responses", "/responses"},
    {"@opencode/ai/providers/openai/responses", "/responses"},
    {"@opencode/ai/providers/anthropic", "/messages"},
    {"@opencode/ai/providers/deepseek", "/chat/completions"},
    {"@opencode/ai/providers/google/interactions", "/interactions"},
    {"@opencode/ai/providers/openrouter", "/chat/completions"},
}};

auto routes_for_package(std::string_view package) -> std::vector<std::string> {
    std::vector<std::string> routes;
    for (const auto& row : package_routes) {
        if (row.package == package) {
            routes.emplace_back(row.route);
        }
    }
    return routes;
}

auto dedupe_valid_env_names(const std::vector<std::string>& candidates)
    -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& name : candidates) {
        if (!detail::valid_provider_env_name(name)) {
            continue;
        }
        if (std::ranges::find(out, name) == out.end()) {
            out.push_back(name);
        }
        if (out.size() == 8U) {
            break;
        }
    }
    return out;
}

// A guest-only variable name used when neither the catalog nor host config
// names one. Prefixed so a provider id starting with a digit is still a valid
// environment variable.
auto derived_env_name(std::string_view name) -> std::string {
    std::string variable{"GLOVE_SHARED_"};
    for (const char c : name) {
        variable.push_back(
            (c >= 'a' && c <= 'z')   ? static_cast<char>(c - 'a' + 'A')
            : (c == '-' || c == '.') ? '_'
                                     : c
        );
    }
    variable += "_API_KEY";
    return variable;
}

auto parse_optional_object(std::string_view json, std::string_view what)
    -> std::expected<std::optional<glz::generic>, std::string> {
    if (json.find_first_not_of(" \t\r\n") == std::string_view::npos) {
        return std::optional<glz::generic>{};
    }
    auto parsed = detail::parse_provider_object(json, what);
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    return std::optional<glz::generic>{std::move(*parsed)};
}

auto parse_optional_catalog(std::string_view json)
    -> std::expected<std::optional<glz::generic>, std::string> {
    if (json.find_first_not_of(" \t\r\n") == std::string_view::npos) {
        return std::optional<glz::generic>{};
    }
    auto parsed = detail::parse_provider_json_limit(
        json, "the OpenCode provider catalog", detail::max_provider_catalog_bytes
    );
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    if (!parsed->is_array()) {
        return std::unexpected(std::string{"the OpenCode provider catalog is not a JSON array"});
    }
    return std::optional<glz::generic>{std::move(*parsed)};
}

auto provider_label(std::string_view name) -> std::string {
    return "OpenCode provider '" + printable(name) + "'";
}

} // namespace

auto resolve_opencode_shared_provider(
    std::string_view name, std::string_view catalog_json, std::string_view config_json
) -> std::expected<opencode_shared_provider, std::string> {
    if (!valid_pi_provider_name(name)) {
        return std::unexpected("invalid OpenCode provider name '" + printable(name) + "'");
    }
    auto catalog = parse_optional_catalog(catalog_json);
    if (!catalog) {
        return std::unexpected(catalog.error());
    }
    auto config = parse_optional_object(config_json, "OpenCode config");
    if (!config) {
        return std::unexpected(config.error());
    }

    // Catalog entry: package, baseURL and API-key env names from OpenCode's
    // own resolved provider list. Duplicate entries for one id may be
    // identical (merged); a different package or baseURL is ambiguous.
    std::set<std::string> catalog_packages;
    std::set<std::string> catalog_base_urls;
    std::vector<std::string> catalog_env;
    if (catalog && catalog->has_value()) {
        for (const auto& item : (*catalog)->get_array()) {
            if (!item.is_object()) {
                continue;
            }
            const auto* info = json_object_field(item.get_object(), "info");
            if (info == nullptr) {
                continue;
            }
            auto id = json_string_field(*info, "id");
            if (!id || *id != name) {
                continue;
            }
            if (auto package = json_string_field(*info, "package")) {
                catalog_packages.insert(std::move(*package));
            }
            if (const auto* settings = json_object_field(*info, "settings")) {
                if (auto url = json_string_field(*settings, "baseURL")) {
                    catalog_base_urls.insert(std::move(*url));
                }
            }
            auto env = json_string_array_field(item.get_object(), "environment");
            catalog_env.insert(catalog_env.end(), env.begin(), env.end());
        }
    }

    // Host config entry (V2 `providers` map or normalized/legacy `provider`).
    const glz::generic::object_t* provider_cfg = nullptr;
    if (config && config->has_value()) {
        for (const std::string_view key : {"providers", "provider"}) {
            if (const auto* map = json_object_field((*config)->get_object(), key)) {
                if (const auto* entry = json_object_field(*map, name)) {
                    provider_cfg = entry;
                    break;
                }
            }
        }
    }
    std::optional<std::string> config_base_url;
    std::optional<std::string> config_package;
    std::vector<std::string> config_env;
    if (provider_cfg != nullptr) {
        for (const std::string_view section : {"settings", "options"}) {
            if (const auto* settings = json_object_field(*provider_cfg, section)) {
                if (auto url = json_string_field(*settings, "baseURL")) {
                    config_base_url = std::move(*url);
                    break;
                }
            }
        }
        config_package = json_string_field(*provider_cfg, "package");
        if (!config_package) {
            config_package = json_string_field(*provider_cfg, "npm");
        }
        config_env = json_string_array_field(*provider_cfg, "env");
    }

    if (catalog_packages.size() > 1U) {
        return std::unexpected(provider_label(name) + " has multiple packages in the host catalog");
    }
    std::string package;
    if (!catalog_packages.empty()) {
        package = *catalog_packages.begin();
    }
    if (config_package && !package.empty() && *config_package != package) {
        return std::unexpected(
            provider_label(name) + " package '" + printable(*config_package) +
            "' conflicts with the host catalog package '" + printable(package) + "'"
        );
    }
    if (package.empty() && config_package) {
        package = std::move(*config_package);
    }
    if (package.empty()) {
        return std::unexpected(
            provider_label(name) +
            " has no wire package in the host catalog or config; cannot choose safe routes"
        );
    }
    const auto routes = routes_for_package(package);
    if (routes.empty()) {
        return std::unexpected(
            provider_label(name) + " uses unsupported package '" + printable(package) + "'"
        );
    }

    if (catalog_base_urls.size() > 1U) {
        return std::unexpected(
            provider_label(name) + " has " + std::to_string(catalog_base_urls.size()) +
            " base URLs; exactly one is supported"
        );
    }
    std::optional<std::string> catalog_base_url;
    if (!catalog_base_urls.empty()) {
        catalog_base_url = *catalog_base_urls.begin();
    }
    if (!config_base_url && !catalog_base_url) {
        return std::unexpected(
            provider_label(name) + " has no base URL in the host catalog or config"
        );
    }

    std::expected<detail::provider_upstream, std::string> chosen =
        std::unexpected(std::string{"no base URL"});
    if (config_base_url) {
        chosen = detail::parse_provider_base_url(*config_base_url);
    } else {
        chosen = detail::parse_provider_base_url(*catalog_base_url);
    }
    if (!chosen) {
        return std::unexpected(provider_label(name) + " cannot be shared: " + chosen.error());
    }
    std::vector<std::string> catalog_hosts;
    if (catalog_base_url) {
        auto parsed_catalog = detail::parse_provider_base_url(*catalog_base_url);
        if (!parsed_catalog) {
            return std::unexpected(
                provider_label(name) + " catalog base URL is invalid: " + parsed_catalog.error()
            );
        }
        catalog_hosts.push_back(parsed_catalog->host);
    }
    // A host config override replaces the catalog origin. The caller requires
    // --share-credential-origin only when that host is not one the catalog
    // names (a redirect); a custom provider has no catalog hosts.

    auto env_names = dedupe_valid_env_names(config_env.empty() ? catalog_env : config_env);
    if (env_names.empty()) {
        env_names.push_back(derived_env_name(name));
    }

    opencode_shared_provider out;
    out.endpoint.name = std::string{name};
    out.endpoint.host = chosen->host;
    out.endpoint.port = chosen->port;
    out.endpoint.base_path = chosen->path;
    out.endpoint.allowed_paths.reserve(routes.size());
    for (const auto& route : routes) {
        out.endpoint.allowed_paths.push_back(chosen->path + route);
    }
    out.endpoint.origin_from_models_json = config_base_url.has_value();
    out.endpoint.catalog_hosts = std::move(catalog_hosts);
    out.package = std::move(package);
    out.key_environment_variables = std::move(env_names);
    return out;
}

auto opencode_shared_provider_secret(std::string_view name, std::string_view auth_export_json)
    -> std::expected<pi_shared_secret, std::string> {
    if (!valid_pi_provider_name(name)) {
        return std::unexpected("invalid OpenCode provider name '" + printable(name) + "'");
    }
    auto parsed = detail::parse_provider_json(auth_export_json, "the OpenCode credential export");
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    std::vector<const glz::generic*> entries;
    if (parsed->is_array()) {
        for (const auto& item : parsed->get_array()) {
            entries.push_back(&item);
        }
    } else if (parsed->is_object()) {
        entries.push_back(&*parsed);
    } else {
        return std::unexpected(std::string{"the OpenCode credential export is not a JSON list"});
    }

    std::optional<std::string> key;
    bool saw_oauth = false;
    bool saw_unsupported = false;
    for (const auto* entry : entries) {
        if (!entry->is_object()) {
            continue;
        }
        const auto& object = entry->get_object();
        auto integration = json_string_field(object, "integrationID");
        if (!integration || *integration != name) {
            continue;
        }
        if (const auto active = object.find("active"); active != object.end() &&
                                                       active->second.is_boolean() &&
                                                       !active->second.get_boolean()) {
            continue;
        }
        const auto* value = json_object_field(object, "value");
        if (value == nullptr) {
            saw_unsupported = true;
            continue;
        }
        const auto type = json_string_field(*value, "type");
        if (type == "oauth") {
            saw_oauth = true;
            continue;
        }
        if (type != "key" && type != "api_key") {
            saw_unsupported = true;
            continue;
        }
        auto candidate = json_string_field(*value, "key");
        if (!candidate || candidate->empty()) {
            saw_unsupported = true;
            continue;
        }
        if (key && *key != *candidate) {
            return std::unexpected(provider_label(name) + " has more than one active API key");
        }
        key = std::move(*candidate);
    }
    if (!key) {
        if (saw_oauth) {
            return std::unexpected(
                provider_label(name) +
                " is a subscription (OAuth) login; sharing subscription logins is not supported "
                "yet. Use an API key for this provider."
            );
        }
        if (saw_unsupported) {
            return std::unexpected(provider_label(name) + " has an unsupported credential type");
        }
        return std::unexpected(
            provider_label(name) + " has no active API key in OpenCode's credential store"
        );
    }
    auto checked = detail::checked_provider_secret_value(std::move(*key), provider_label(name));
    if (!checked) {
        return std::unexpected(checked.error());
    }
    return pi_shared_secret{.value = std::move(*checked), .environment_variable = std::nullopt};
}

} // namespace glove::run
