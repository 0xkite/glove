#pragma once

#include "glove/run/pi_provider_share.hpp"

#include <expected>
#include <string>
#include <string_view>
#include <vector>

namespace glove::run {

// One shareable OpenCode V2 provider resolved from the client's own data.
// `endpoint` carries the same origin/path/secret shape the mediated endpoint
// uses for Pi; `package` is the client's wire adapter that selected the route
// rows, and `key_environment_variables` are the API-key variable names the
// guest provider entry should read (set to the session nonce by the runner).
struct opencode_shared_provider {
    pi_shared_provider endpoint;
    std::string package;
    std::vector<std::string> key_environment_variables;
};

// Resolve one provider from OpenCode's resolved provider catalog (the
// decompressed `models-dev:*:catalog` list) and host config JSON. The host
// config may override `settings.baseURL` (V2) or `options.baseURL` (legacy);
// that override sets `origin_from_models_json` so the caller can require
// `--share-credential-origin <host>` when the host differs from the catalog.
// Routes come from a fixed table keyed by the client's provider package, never
// by provider id. Unknown packages, unnamed packages, multiple origins and
// non-HTTPS/loopback/templated base URLs are refused.
[[nodiscard]] auto resolve_opencode_shared_provider(
    std::string_view name, std::string_view catalog_json, std::string_view config_json
) -> std::expected<opencode_shared_provider, std::string>;

// Read one API key from `opencode auth export <provider>` JSON (a list of
// credential entries, or one entry object). Only an active `key`/`api_key`
// entry is accepted; OAuth/subscription entries and other credential types are
// refused by name. The secret is never included in an error.
[[nodiscard]] auto
opencode_shared_provider_secret(std::string_view name, std::string_view auth_export_json)
    -> std::expected<pi_shared_secret, std::string>;

} // namespace glove::run
