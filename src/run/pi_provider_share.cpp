#include "glove/run/pi_provider_share.hpp"

#include "glove/run/pi_host_config.hpp"

#include "provider_share_common.hpp"

#include <glaze/glaze.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <set>
#include <string>
#include <utility>

namespace glove::run {

namespace {

// Method/path limits per Pi API type, relative to the provider base path.
// Keyed by the wire protocol, not by provider: every provider that speaks one
// of these shares its row. An API type absent here cannot be shared.
struct api_route {
    std::string_view api;
    std::string_view path;
};

// `/*:suffix` admits one model segment ending in that method, so a shared
// Google key reaches generation and token counting only, not batch, embedding,
// or media endpoints under the same collection.
constexpr std::array<api_route, 6> api_routes{{
    {"openai-completions", "/chat/completions"},
    {"openai-responses", "/responses"},
    {"anthropic-messages", "/v1/messages"},
    {"google-generative-ai", "/models/*:generateContent"},
    {"google-generative-ai", "/models/*:streamGenerateContent"},
    {"google-generative-ai", "/models/*:countTokens"},
}};

auto parse_object(std::string_view json, std::string_view what)
    -> std::expected<glz::generic, std::string> {
    return detail::parse_provider_object(json, what);
}

auto string_field(const glz::generic::object_t& object, std::string_view key)
    -> std::optional<std::string> {
    return detail::json_string_field(object, key);
}

auto object_field(const glz::generic::object_t& object, std::string_view key)
    -> const glz::generic::object_t* {
    return detail::json_object_field(object, key);
}

using upstream = detail::provider_upstream;

auto parse_base_url(std::string_view url) -> std::expected<upstream, std::string> {
    return detail::parse_provider_base_url(url);
}

auto is_env_reference(std::string_view value) -> std::optional<std::string_view> {
    if (!value.starts_with('$')) {
        return std::nullopt;
    }
    auto name = value.substr(1);
    if (name.starts_with('{')) {
        if (!name.ends_with('}')) {
            return std::nullopt;
        }
        name = name.substr(1, name.size() - 2);
    }
    if (name.empty() || (name.front() >= '0' && name.front() <= '9') ||
        !std::ranges::all_of(name, [](char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                   c == '_';
        })) {
        return std::nullopt;
    }
    return name;
}

auto checked_secret(
    std::string value, std::string_view name, std::optional<std::string> variable = std::nullopt
) -> std::expected<pi_shared_secret, std::string> {
    auto checked = detail::checked_provider_secret_value(
        std::move(value), "Pi provider '" + printable(name) + "'"
    );
    if (!checked) {
        return std::unexpected(checked.error());
    }
    return pi_shared_secret{
        .value = std::move(*checked), .environment_variable = std::move(variable)
    };
}

// Pi's default variable for most providers: `deepseek` -> `DEEPSEEK_API_KEY`.
auto conventional_key_variable(std::string_view name) -> std::string {
    std::string variable;
    for (const char c : name) {
        variable.push_back(
            (c >= 'a' && c <= 'z')   ? static_cast<char>(c - 'a' + 'A')
            : (c == '-' || c == '.') ? '_'
                                     : c
        );
    }
    return variable + "_API_KEY";
}

} // namespace

auto valid_pi_provider_name(std::string_view name) -> bool {
    if (name.empty() || name.size() > 64) {
        return false;
    }
    const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
    return alnum(name.front()) &&
           std::ranges::all_of(
               name, [&](char c) { return alnum(c) || c == '.' || c == '_' || c == '-'; }
           ) &&
           name.find("..") == std::string_view::npos;
}

auto resolve_pi_shared_provider(
    std::string_view name, std::string_view catalog_json, std::string_view models_json
) -> std::expected<pi_shared_provider, std::string> {
    if (!valid_pi_provider_name(name)) {
        return std::unexpected("invalid Pi provider name '" + printable(name) + "'");
    }
    auto catalog = parse_object(catalog_json, "the Pi provider catalog");
    if (!catalog) {
        return std::unexpected(catalog.error());
    }
    auto models = parse_object(models_json, "models.json");
    if (!models) {
        return std::unexpected(models.error());
    }

    std::set<std::string> base_urls;
    std::set<std::string> apis;
    bool known = false;
    bool from_models_json = false;
    std::vector<std::string> catalog_urls;
    for (const auto& [group, rows] : catalog->get_object()) {
        if (!rows.is_object()) {
            continue;
        }
        for (const auto& [key, row] : rows.get_object()) {
            if (!row.is_object()) {
                continue;
            }
            const auto& fields = row.get_object();
            if (string_field(fields, "provider") != name) {
                continue;
            }
            known = true;
            if (auto api = string_field(fields, "api")) {
                apis.insert(std::move(*api));
            }
            if (auto url = string_field(fields, "baseUrl")) {
                catalog_urls.push_back(std::move(*url));
            }
        }
    }
    const glz::generic::object_t* custom = nullptr;
    if (const auto* providers = object_field(models->get_object(), "providers")) {
        custom = object_field(*providers, name);
    }
    if (custom != nullptr) {
        known = true;
        if (auto url = string_field(*custom, "baseUrl")) {
            base_urls.insert(std::move(*url));
            from_models_json = true;
        } else {
            base_urls.insert(catalog_urls.begin(), catalog_urls.end());
        }
        if (auto api = string_field(*custom, "api")) {
            apis.insert(std::move(*api));
        }
        if (const auto list = custom->find("models");
            list != custom->end() && list->second.is_array()) {
            for (const auto& model : list->second.get_array()) {
                if (!model.is_object()) {
                    continue;
                }
                if (auto api = string_field(model.get_object(), "api")) {
                    apis.insert(std::move(*api));
                }
                if (auto url = string_field(model.get_object(), "baseUrl")) {
                    base_urls.insert(std::move(*url));
                    from_models_json = true;
                }
            }
        }
    } else {
        base_urls.insert(catalog_urls.begin(), catalog_urls.end());
    }
    if (!known) {
        return std::unexpected(
            "Pi provider '" + std::string{name} + "' is not in Pi's catalog or the host models.json"
        );
    }

    std::set<upstream> upstreams;
    for (const auto& url : base_urls) {
        auto parsed = parse_base_url(url);
        if (!parsed) {
            return std::unexpected(
                "Pi provider '" + std::string{name} + "' cannot be shared: " + parsed.error()
            );
        }
        upstreams.insert(std::move(*parsed));
    }
    if (upstreams.size() != 1) {
        return std::unexpected(
            "Pi provider '" + std::string{name} + "' cannot be shared: it has " +
            std::to_string(upstreams.size()) + " base URLs; exactly one is supported"
        );
    }

    pi_shared_provider out;
    out.name = std::string{name};
    out.host = upstreams.begin()->host;
    out.port = upstreams.begin()->port;
    out.base_path = upstreams.begin()->path;
    out.origin_from_models_json = from_models_json;
    std::set<std::string> catalog_host_set;
    for (const auto& url : catalog_urls) {
        if (auto parsed = parse_base_url(url)) {
            catalog_host_set.insert(parsed->host);
        }
    }
    out.catalog_hosts.assign(catalog_host_set.begin(), catalog_host_set.end());
    for (const auto& route : api_routes) {
        if (apis.contains(std::string{route.api})) {
            out.allowed_paths.push_back(out.base_path + std::string{route.path});
        }
    }
    if (out.allowed_paths.empty()) {
        std::string listed;
        for (const auto& api : apis) {
            listed += (listed.empty() ? "" : ", ") + printable(api);
        }
        return std::unexpected(
            "Pi provider '" + std::string{name} + "' cannot be shared: API type(s) [" + listed +
            "] are not supported"
        );
    }
    return out;
}

auto pi_shared_provider_secret(
    std::string_view name,
    std::string_view auth_json,
    std::string_view models_json,
    const pi_environment_lookup& environment
) -> std::expected<pi_shared_secret, std::string> {
    const std::string label = "Pi provider '" + printable(name) + "'";
    auto auth = parse_object(auth_json, "auth.json");
    if (!auth) {
        return std::unexpected(auth.error());
    }
    if (const auto found = auth->get_object().find(name); found != auth->get_object().end()) {
        if (!found->second.is_object()) {
            return std::unexpected(label + " has a malformed auth.json entry");
        }
        const auto& entry = found->second.get_object();
        const auto type = string_field(entry, "type");
        if (type == "oauth") {
            return std::unexpected(
                label +
                " is a subscription (OAuth) login; sharing subscription logins is not supported "
                "yet. Use an API key for this provider."
            );
        }
        if (type != "api_key") {
            return std::unexpected(label + " has an unsupported auth.json credential type");
        }
        auto key = string_field(entry, "key");
        if (!key) {
            return std::unexpected(label + " has no API key in auth.json");
        }
        return checked_secret(std::move(*key), name);
    }

    auto models = parse_object(models_json, "models.json");
    if (!models) {
        return std::unexpected(models.error());
    }
    const glz::generic::object_t* custom = nullptr;
    if (const auto* providers = object_field(models->get_object(), "providers")) {
        custom = object_field(*providers, name);
    }
    const auto api_key = custom != nullptr ? string_field(*custom, "apiKey") : std::nullopt;
    if (!api_key) {
        const auto variable = conventional_key_variable(name);
        if (auto value = environment ? environment(variable) : std::nullopt) {
            return checked_secret(std::move(*value), name, variable);
        }
        return std::unexpected(label + " has no API key in auth.json, models.json, or " + variable);
    }
    if (api_key->starts_with('!')) {
        return std::unexpected(label + " uses a command-provided API key, which is not shared");
    }
    if (const auto variable = is_env_reference(*api_key)) {
        auto value = environment ? environment(*variable) : std::nullopt;
        if (!value) {
            return std::unexpected(
                label + " names environment variable " + std::string{*variable} +
                ", which is not set on the host"
            );
        }
        return checked_secret(std::move(*value), name, std::string{*variable});
    }
    if (api_key->starts_with('$')) {
        return std::unexpected(label + " has an API key template that is not a plain variable");
    }
    return checked_secret(*api_key, name);
}

} // namespace glove::run
