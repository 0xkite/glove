// Resolving a shareable OpenCode V2 provider from the client's own data: its
// resolved provider catalog (models-dev cache) and host config, and reading an
// API key from `opencode auth export` output. Every provider goes through the
// same code; only the data differs.

#include "glove/run/opencode_provider_share.hpp"

#include "opencode_host_data.hpp"

#include <unistd.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#define REQUIRE(cond)                                                                              \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "REQUIRE failed: %s @ %s:%d\n", #cond, __FILE__, __LINE__);       \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

namespace {

using glove::run::opencode_shared_provider;
using glove::run::opencode_shared_provider_secret;
using glove::run::resolve_opencode_shared_provider;

auto catalog() -> std::string {
    return R"([
        {"info":{"id":"google","package":"@opencode/ai/providers/google/interactions","settings":{"baseURL":"https://generativelanguage.googleapis.com/v1beta"}},
         "environment":["GOOGLE_API_KEY","GOOGLE_GENERATIVE_AI_API_KEY","GEMINI_API_KEY"],"models":[{"id":"g1"}]},
        {"info":{"id":"deepseek","package":"@opencode/ai/providers/openai-compatible","settings":{"baseURL":"https://api.deepseek.com"}},
         "environment":["DEEPSEEK_API_KEY"]},
        {"info":{"id":"anthropic","package":"@opencode/ai/providers/anthropic","settings":{"baseURL":"https://api.anthropic.com/v1"}},
         "environment":["ANTHROPIC_API_KEY"]},
        {"info":{"id":"openai","package":"@opencode/ai/providers/openai/responses","settings":{"baseURL":"https://api.openai.com/v1"}},
         "environment":["OPENAI_API_KEY"]},
        {"info":{"id":"openrouter","package":"@opencode/ai/providers/openrouter","settings":{"baseURL":"https://openrouter.ai/api/v1"}},
         "environment":["OPENROUTER_API_KEY"]},
        {"info":{"id":"custom","package":"@opencode/ai/providers/openai-compatible","settings":{"baseURL":"https://api.custom.example/v1"}},
         "environment":["CUSTOM_API_KEY"]},
        {"info":{"id":"weird","package":"@opencode/ai/providers/unknown","settings":{"baseURL":"https://api.weird.example"}},
         "environment":["WEIRD_API_KEY"]},
        {"info":{"id":"shadow","package":"@opencode/ai/providers/openai-compatible","settings":{"baseURL":"https://one.example/v1"}},
         "environment":["SHADOW_API_KEY"]},
        {"info":{"id":"shadow","package":"@opencode/ai/providers/openai-compatible","settings":{"baseURL":"https://two.example/v1"}},
         "environment":["SHADOW_API_KEY"]}
    ])";
}

auto resolves_packages_to_routes() -> int {
    auto google = resolve_opencode_shared_provider("google", catalog(), "");
    REQUIRE(google.has_value());
    REQUIRE(google->endpoint.name == "google");
    REQUIRE(google->package == "@opencode/ai/providers/google/interactions");
    REQUIRE(google->endpoint.host == "generativelanguage.googleapis.com");
    REQUIRE(google->endpoint.port == 443);
    REQUIRE(google->endpoint.base_path == "/v1beta");
    REQUIRE(google->endpoint.allowed_paths == std::vector<std::string>{"/v1beta/interactions"});
    const std::vector<std::string> google_envs{
        "GOOGLE_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY", "GEMINI_API_KEY"
    };
    REQUIRE(google->key_environment_variables == google_envs);
    REQUIRE(!google->endpoint.origin_from_models_json);
    REQUIRE(
        google->endpoint.catalog_hosts ==
        std::vector<std::string>{"generativelanguage.googleapis.com"}
    );

    auto deepseek = resolve_opencode_shared_provider("deepseek", catalog(), "");
    REQUIRE(deepseek.has_value());
    REQUIRE(deepseek->endpoint.host == "api.deepseek.com");
    REQUIRE(deepseek->endpoint.base_path.empty());
    REQUIRE(deepseek->endpoint.allowed_paths == std::vector<std::string>{"/chat/completions"});

    auto anthropic = resolve_opencode_shared_provider("anthropic", catalog(), "");
    REQUIRE(anthropic.has_value());
    REQUIRE(anthropic->endpoint.host == "api.anthropic.com");
    REQUIRE(anthropic->endpoint.base_path == "/v1");
    REQUIRE(anthropic->endpoint.allowed_paths == std::vector<std::string>{"/v1/messages"});

    auto openai = resolve_opencode_shared_provider("openai", catalog(), "");
    REQUIRE(openai.has_value());
    REQUIRE(openai->endpoint.base_path == "/v1");
    REQUIRE(openai->endpoint.allowed_paths == std::vector<std::string>{"/v1/responses"});

    auto openrouter = resolve_opencode_shared_provider("openrouter", catalog(), "");
    REQUIRE(openrouter.has_value());
    REQUIRE(openrouter->endpoint.base_path == "/api/v1");
    REQUIRE(
        openrouter->endpoint.allowed_paths == std::vector<std::string>{"/api/v1/chat/completions"}
    );
    return 0;
}

auto host_config_overrides_are_redirects() -> int {
    // A settings.baseURL override replaces the catalog origin and needs the
    // operator to confirm the host with --share-credential-origin.
    auto proxied = resolve_opencode_shared_provider(
        "deepseek",
        catalog(),
        R"({"providers":{"deepseek":{"settings":{"baseURL":"https://gw.example.com/deepseek/v1"}}}})"
    );
    REQUIRE(proxied.has_value());
    REQUIRE(proxied->endpoint.host == "gw.example.com");
    REQUIRE(proxied->endpoint.base_path == "/deepseek/v1");
    REQUIRE(
        proxied->endpoint.allowed_paths == std::vector<std::string>{"/deepseek/v1/chat/completions"}
    );
    REQUIRE(proxied->endpoint.origin_from_models_json);
    REQUIRE(proxied->endpoint.catalog_hosts == std::vector<std::string>{"api.deepseek.com"});

    // The legacy `provider` map and `options.baseURL` spelling are accepted.
    auto legacy = resolve_opencode_shared_provider(
        "deepseek",
        catalog(),
        R"({"provider":{"deepseek":{"options":{"baseURL":"https://legacy.example.com/v1"}}}})"
    );
    REQUIRE(legacy.has_value());
    REQUIRE(legacy->endpoint.host == "legacy.example.com");
    REQUIRE(legacy->endpoint.origin_from_models_json);

    // An override on the catalog host still records the override; the caller
    // treats it as a redirect only when the host is not in catalog_hosts.
    auto same_host = resolve_opencode_shared_provider(
        "google",
        catalog(),
        R"({"providers":{"google":{"settings":{"baseURL":"https://generativelanguage.googleapis.com/v1beta/"}}}})"
    );
    REQUIRE(same_host.has_value());
    REQUIRE(same_host->endpoint.base_path == "/v1beta");
    REQUIRE(same_host->endpoint.origin_from_models_json);
    REQUIRE(
        same_host->endpoint.catalog_hosts ==
        std::vector<std::string>{"generativelanguage.googleapis.com"}
    );
    return 0;
}

auto custom_provider_in_config() -> int {
    // A provider defined only in host config works when it names a reviewed
    // package and a single HTTPS baseURL.
    auto custom = resolve_opencode_shared_provider(
        "mygw",
        "",
        R"({"providers":{"mygw":{"package":"@opencode/ai/providers/openai-compatible",)"
        R"("settings":{"baseURL":"https://gw.example.com/v1"}}}})"
    );
    REQUIRE(custom.has_value());
    REQUIRE(custom->endpoint.host == "gw.example.com");
    REQUIRE(custom->endpoint.base_path == "/v1");
    REQUIRE(custom->endpoint.allowed_paths == std::vector<std::string>{"/v1/chat/completions"});
    REQUIRE(custom->endpoint.origin_from_models_json);
    REQUIRE(custom->endpoint.catalog_hosts.empty());

    // Without a package there is no reviewed route row: fail closed.
    auto no_package = resolve_opencode_shared_provider(
        "mygw", "", R"({"providers":{"mygw":{"settings":{"baseURL":"https://gw.example.com/v1"}}}})"
    );
    REQUIRE(!no_package.has_value());

    // An unknown package is refused by name.
    auto unknown_package = resolve_opencode_shared_provider(
        "mygw",
        "",
        R"({"providers":{"mygw":{"package":"@opencode/ai/providers/unknown",)"
        R"("settings":{"baseURL":"https://gw.example.com/v1"}}}})"
    );
    REQUIRE(!unknown_package.has_value());
    return 0;
}

auto refusals() -> int {
    const auto refused = [](std::string_view name, std::string_view cat, std::string_view cfg) {
        return !resolve_opencode_shared_provider(name, cat, cfg).has_value();
    };
    // Unknown provider, bad names, malformed inputs.
    REQUIRE(refused("nowhere", catalog(), ""));
    REQUIRE(refused("../deepseek", catalog(), ""));
    REQUIRE(refused("DeepSeek", catalog(), ""));
    REQUIRE(refused("google", "{", ""));
    REQUIRE(refused("google", "{}", ""));
    REQUIRE(refused("google", catalog(), "["));
    // Unsupported package.
    REQUIRE(refused("weird", catalog(), ""));
    // Two catalog entries name different origins for one provider.
    REQUIRE(refused("shadow", catalog(), ""));
    // Missing baseURL when no catalog entry exists.
    REQUIRE(refused(
        "mygw",
        "",
        R"({"providers":{"mygw":{"package":"@opencode/ai/providers/openai-compatible"}}})"
    ));
    // Non-HTTPS, loopback, templated and ambiguous base URLs.
    REQUIRE(refused(
        "mygw",
        "",
        R"({"providers":{"mygw":{"package":"@opencode/ai/providers/openai-compatible",)"
        R"("settings":{"baseURL":"http://gw.example.com/v1"}}}})"
    ));
    REQUIRE(refused(
        "mygw",
        "",
        R"({"providers":{"mygw":{"package":"@opencode/ai/providers/openai-compatible",)"
        R"("settings":{"baseURL":"https://127.0.0.1:8080/v1"}}}})"
    ));
    REQUIRE(refused(
        "mygw",
        "",
        R"({"providers":{"mygw":{"package":"@opencode/ai/providers/openai-compatible",)"
        R"("settings":{"baseURL":"https://{account}.example.com/v1"}}}})"
    ));
    return 0;
}

auto secrets_from_auth_export() -> int {
    const std::string exported = R"([
        {"id":"cred_1","integrationID":"google","label":"Gemini API key","active":true,
         "value":{"type":"key","key":"google-host-secret-fixture"}},
        {"id":"cred_2","integrationID":"openai","label":"OAuth","active":true,
         "value":{"type":"oauth","access":"openai-access-fixture","refresh":"refresh-fixture"}},
        {"id":"cred_3","integrationID":"deepseek","label":"API key","active":false,
         "value":{"type":"key","key":"inactive-secret-fixture"}},
        {"id":"cred_4","integrationID":"empty","label":"API key","active":true,
         "value":{"type":"key","key":""}},
        {"id":"cred_5","integrationID":"badtype","label":"API key","active":true,
         "value":{"type":"token","key":"wrong-type-fixture"}}
    ])";

    auto google = opencode_shared_provider_secret("google", exported);
    REQUIRE(google.has_value());
    REQUIRE(google->value == "google-host-secret-fixture");
    REQUIRE(!google->environment_variable.has_value());

    // A single exported entry object is accepted too.
    auto single = opencode_shared_provider_secret(
        "google",
        R"({"integrationID":"google","active":true,"value":{"type":"key","key":"single-fixture"}})"
    );
    REQUIRE(single.has_value());
    REQUIRE(single->value == "single-fixture");

    const auto refused =
        [&](std::string_view name, std::string_view body, std::string_view must_not_contain) {
            auto result = opencode_shared_provider_secret(name, body);
            if (result.has_value()) {
                return false;
            }
            return must_not_contain.empty() ||
                   result.error().find(must_not_contain) == std::string::npos;
        };
    REQUIRE(refused("nowhere", exported, "fixture"));
    REQUIRE(refused("openai", exported, "openai-access-fixture"));
    REQUIRE(refused("deepseek", exported, "inactive-secret-fixture"));
    REQUIRE(refused("empty", exported, "google-host-secret-fixture"));
    REQUIRE(refused("badtype", exported, "wrong-type-fixture"));
    REQUIRE(refused("google", "{}", ""));
    REQUIRE(refused("google", "[", ""));
    return 0;
}

auto stage_merges_existing_guest_config() -> int {
    namespace fs = std::filesystem;
    const auto base = fs::temp_directory_path() /
                      ("glove_oc_stage_" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base / ".config" / "opencode", ec);
    {
        std::ofstream(
            base / ".config" / "opencode" / "opencode.json"
        ) << R"({"plugins":["x"],"providers":{"other":{"settings":{"baseURL":"https://other.example"}}}})";
    }
    auto staged = glove::run::detail::stage_opencode_shared_provider(
        base, "mygw", {"MYGW_API_KEY"}, "http://127.0.0.1:1234/p/mygw/v1"
    );
    REQUIRE(staged.has_value());
    std::string text;
    {
        std::ifstream in(*staged);
        std::ostringstream buffer;
        buffer << in.rdbuf();
        text = buffer.str();
    }
    REQUIRE(text.find("\"mygw\"") != std::string::npos);
    REQUIRE(text.find("\"MYGW_API_KEY\"") != std::string::npos);
    REQUIRE(text.find("http://127.0.0.1:1234/p/mygw/v1") != std::string::npos);
    REQUIRE(text.find("\"other\"") != std::string::npos);
    REQUIRE(text.find("\"plugins\"") != std::string::npos);
    REQUIRE(text.find("\"x\"") != std::string::npos);

    auto again = glove::run::detail::stage_opencode_shared_provider(
        base, "mygw", {"MYGW_API_KEY", "GOOGLE_API_KEY"}, "http://127.0.0.1:1234/p/mygw/v2"
    );
    REQUIRE(again.has_value());
    std::string second;
    {
        std::ifstream in(*again);
        std::ostringstream buffer;
        buffer << in.rdbuf();
        second = buffer.str();
    }
    REQUIRE(second.find("http://127.0.0.1:1234/p/mygw/v2") != std::string::npos);
    REQUIRE(second.find("GOOGLE_API_KEY") != std::string::npos);
    REQUIRE(second.find("\"other\"") != std::string::npos);
    REQUIRE(second.find("/p/mygw/v1") == std::string::npos);

    { std::ofstream(base / ".config" / "opencode" / "opencode.jsonc") << "{}"; }
    auto refused = glove::run::detail::stage_opencode_shared_provider(
        base, "mygw", {"MYGW_API_KEY"}, "http://127.0.0.1:1234/p/mygw/v1"
    );
    REQUIRE(!refused.has_value());
    fs::remove_all(base, ec);
    return 0;
}

} // namespace

auto main() -> int {
    if (resolves_packages_to_routes() != 0) {
        return 1;
    }
    if (host_config_overrides_are_redirects() != 0) {
        return 1;
    }
    if (custom_provider_in_config() != 0) {
        return 1;
    }
    if (refusals() != 0) {
        return 1;
    }
    if (secrets_from_auth_export() != 0) {
        return 1;
    }
    return stage_merges_existing_guest_config();
}
