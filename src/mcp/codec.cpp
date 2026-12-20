#include "src/mcp/codec.hpp"

#include "glove/mcp/messages.hpp"

#include "src/mcp/jsonrpc.hpp"
#include "src/mcp/mcp_messages.hpp"

#include <glaze/json.hpp>

#include <array>
#include <charconv>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace glove::mcp::codec {

namespace {

// MCP servers freely add fields beyond the spec (e.g. yams emits a top-level
// `_meta`). Read with `error_on_unknown_keys=false` for forward-compatible
// extensions and `null_terminated=false` so untrusted `std::string_view` spans
// are parsed in-place with strict end-of-buffer checks and zero copy.
constexpr glz::opts lenient_read_opts{
    .null_terminated = false,
    .error_on_unknown_keys = false,
};

template<class T> auto read_lenient(std::string_view buffer) -> std::expected<T, std::string> {
    T value{};
    auto ec = glz::read<lenient_read_opts>(value, buffer);
    if (ec) {
        return std::unexpected(glz::format_error(ec, buffer));
    }
    return value;
}

constexpr std::string_view hex_digits = "0123456789abcdef";

void append_json_string(std::string& out, std::string_view value) {
    out.push_back('"');
    std::size_t run_start = 0;
    for (std::size_t i = 0; i < value.size(); ++i) {
        const auto byte = static_cast<unsigned char>(value[i]);
        if (byte >= 0x20U && byte != '"' && byte != '\\') {
            continue;
        }
        if (i > run_start) {
            out.append(value.data() + run_start, i - run_start);
        }
        switch (byte) {
        case '"':
            out.append("\\\"");
            break;
        case '\\':
            out.append("\\\\");
            break;
        case '\b':
            out.append("\\b");
            break;
        case '\f':
            out.append("\\f");
            break;
        case '\n':
            out.append("\\n");
            break;
        case '\r':
            out.append("\\r");
            break;
        case '\t':
            out.append("\\t");
            break;
        default: {
            std::array<char, 6> escape{
                '\\', 'u', '0', '0', hex_digits[byte >> 4U], hex_digits[byte & 0x0FU]
            };
            out.append(escape.data(), escape.size());
            break;
        }
        }
        run_start = i + 1U;
    }
    if (run_start < value.size()) {
        out.append(value.data() + run_start, value.size() - run_start);
    }
    out.push_back('"');
}

void append_int64(std::string& out, std::int64_t value) {
    std::array<char, 32> buf{};
    const auto [ptr, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), value);
    if (ec == std::errc{}) {
        out.append(buf.data(), static_cast<std::size_t>(ptr - buf.data()));
    }
}

void append_id(std::string& out, std::int64_t id) {
    out.append(R"("id":)");
    append_int64(out, id);
}

} // namespace

auto encode_request(std::int64_t id, std::string_view method, std::string_view params_json)
    -> std::expected<std::string, std::string> {
    const std::string_view params = params_json.empty() ? std::string_view{"{}"} : params_json;
    std::string out;
    out.reserve(56U + method.size() + params.size());
    out.append(R"({"jsonrpc":"2.0",)");
    append_id(out, id);
    out.append(R"(,"method":)");
    append_json_string(out, method);
    out.append(R"(,"params":)");
    out.append(params);
    out.push_back('}');
    return out;
}

auto decode_response(std::string_view frame)
    -> std::expected<jsonrpc_response_envelope, std::string> {
    auto env = read_lenient<jsonrpc_response_envelope>(frame);
    if (!env) {
        return std::unexpected(env.error());
    }
    if (env->jsonrpc != "2.0") {
        return std::unexpected(std::string{"jsonrpc field missing or != \"2.0\""});
    }
    if (env->result.has_value() == env->error.has_value()) {
        return std::unexpected(
            std::string{"jsonrpc response must have exactly one of result or error"}
        );
    }
    return env;
}

auto build_initialize_request(
    std::int64_t id, std::string_view client_name, std::string_view client_version
) -> std::expected<std::string, std::string> {
    std::string out;
    out.reserve(144U + client_protocol_version.size() + client_name.size() + client_version.size());
    out.append(R"({"jsonrpc":"2.0",)");
    append_id(out, id);
    out.append(R"(,"method":"initialize","params":{"protocolVersion":)");
    append_json_string(out, client_protocol_version);
    out.append(R"(,"capabilities":{},"clientInfo":{"name":)");
    append_json_string(out, client_name);
    out.append(R"(,"version":)");
    append_json_string(out, client_version);
    out.append("}}}");
    return out;
}

auto parse_initialize_result(const jsonrpc_response_envelope& env)
    -> std::expected<server_info, std::string> {
    if (env.error) {
        return std::unexpected(std::string{"server error: "} + env.error->message);
    }
    if (!env.result) {
        return std::unexpected(std::string{"missing result"});
    }
    auto value = read_lenient<mcp_initialize_result>(env.result->str);
    if (!value) {
        return std::unexpected(value.error());
    }

    bool negotiated_known = false;
    for (auto v : supported_protocol_versions) {
        if (v == value->protocolVersion) {
            negotiated_known = true;
            break;
        }
    }
    if (!negotiated_known) {
        return std::unexpected(
            std::string{"server returned unsupported protocolVersion: "} + value->protocolVersion
        );
    }

    return server_info{
        .name = std::move(value->serverInfo.name),
        .version = std::move(value->serverInfo.version),
        .protocol_version = std::move(value->protocolVersion),
    };
}

auto build_initialized_notification() -> std::expected<std::string, std::string> {
    // Notification: no id, no params required by spec.
    return std::string{R"({"jsonrpc":"2.0","method":"notifications/initialized"})"};
}

auto build_tools_list_request(std::int64_t id) -> std::expected<std::string, std::string> {
    std::string out;
    out.reserve(64U);
    out.append(R"({"jsonrpc":"2.0",)");
    append_id(out, id);
    out.append(R"(,"method":"tools/list","params":{}})");
    return out;
}

auto parse_tools_list_result(const jsonrpc_response_envelope& env)
    -> std::expected<std::vector<tool_descriptor>, std::string> {
    if (env.error) {
        return std::unexpected(std::string{"server error: "} + env.error->message);
    }
    if (!env.result) {
        return std::unexpected(std::string{"missing result"});
    }
    auto value = read_lenient<mcp_tools_list_result>(env.result->str);
    if (!value) {
        return std::unexpected(value.error());
    }

    std::vector<tool_descriptor> out;
    out.reserve(value->tools.size());
    for (auto& t : value->tools) {
        tool_annotations ann;
        if (t.annotations) {
            ann.has_annotations = true;
            ann.read_only_hint = t.annotations->readOnlyHint.value_or(false);
            ann.destructive_hint = t.annotations->destructiveHint.value_or(false);
            ann.idempotent_hint = t.annotations->idempotentHint.value_or(false);
            ann.open_world_hint = t.annotations->openWorldHint.value_or(false);
        }
        out.push_back(
            tool_descriptor{
                .name = std::move(t.name),
                .description = std::move(t.description),
                .input_schema_json = std::move(t.inputSchema.str),
                .annotations = ann,
            }
        );
    }
    return out;
}

auto build_tools_call_request(std::int64_t id, const tool_call_request& req)
    -> std::expected<std::string, std::string> {
    const std::string_view args =
        req.arguments_json.empty() ? std::string_view{"{}"} : std::string_view{req.arguments_json};
    std::string out;
    out.reserve(80U + req.name.size() + args.size());
    out.append(R"({"jsonrpc":"2.0",)");
    append_id(out, id);
    out.append(R"(,"method":"tools/call","params":{"name":)");
    append_json_string(out, req.name);
    out.append(R"(,"arguments":)");
    out.append(args);
    out.append("}}");
    return out;
}

auto parse_tools_call_result(const jsonrpc_response_envelope& env)
    -> std::expected<tool_call_result, std::string> {
    if (env.error) {
        return tool_call_result{
            .status = tool_call_status::execution_error,
            .content = {},
            .structured_json = {},
            .error_message = env.error->message,
        };
    }
    if (!env.result) {
        return std::unexpected(std::string{"missing result"});
    }
    auto value = read_lenient<mcp_tools_call_result>(env.result->str);
    if (!value) {
        return std::unexpected(value.error());
    }

    std::size_t total_bytes = 0;
    for (const auto& block : value->content) {
        total_bytes += block.text.size() + 1U;
    }
    std::string flattened;
    flattened.reserve(total_bytes);
    for (const auto& block : value->content) {
        if (!flattened.empty()) {
            flattened.push_back('\n');
        }
        flattened.append(block.text);
    }
    return tool_call_result{
        .status = value->isError ? tool_call_status::execution_error : tool_call_status::ok,
        .content = std::move(flattened),
        .structured_json =
            value->structuredContent ? std::move(value->structuredContent->str) : std::string{},
        .error_message =
            value->isError ? std::string{"server reported isError=true"} : std::string{},
    };
}

auto build_resources_list_request(std::int64_t id) -> std::expected<std::string, std::string> {
    std::string out;
    out.reserve(72U);
    out.append(R"({"jsonrpc":"2.0",)");
    append_id(out, id);
    out.append(R"(,"method":"resources/list","params":{}})");
    return out;
}

auto parse_resources_list_result(const jsonrpc_response_envelope& env)
    -> std::expected<std::vector<resource_descriptor>, std::string> {
    if (env.error) {
        return std::unexpected(std::string{"server error: "} + env.error->message);
    }
    if (!env.result) {
        return std::unexpected(std::string{"missing result"});
    }
    auto value = read_lenient<mcp_resources_list_result>(env.result->str);
    if (!value) {
        return std::unexpected(value.error());
    }
    std::vector<resource_descriptor> out;
    out.reserve(value->resources.size());
    for (auto& r : value->resources) {
        out.push_back(
            resource_descriptor{
                .uri = std::move(r.uri),
                .name = std::move(r.name),
                .description = r.description ? std::move(*r.description) : std::string{},
                .mime_type = r.mimeType ? std::move(*r.mimeType) : std::string{},
            }
        );
    }
    return out;
}

auto build_prompts_list_request(std::int64_t id) -> std::expected<std::string, std::string> {
    std::string out;
    out.reserve(72U);
    out.append(R"({"jsonrpc":"2.0",)");
    append_id(out, id);
    out.append(R"(,"method":"prompts/list","params":{}})");
    return out;
}

auto parse_prompts_list_result(const jsonrpc_response_envelope& env)
    -> std::expected<std::vector<prompt_descriptor>, std::string> {
    if (env.error) {
        return std::unexpected(std::string{"server error: "} + env.error->message);
    }
    if (!env.result) {
        return std::unexpected(std::string{"missing result"});
    }
    auto value = read_lenient<mcp_prompts_list_result>(env.result->str);
    if (!value) {
        return std::unexpected(value.error());
    }
    std::vector<prompt_descriptor> out;
    out.reserve(value->prompts.size());
    for (auto& p : value->prompts) {
        out.push_back(
            prompt_descriptor{
                .name = std::move(p.name),
                .description = p.description ? std::move(*p.description) : std::string{},
                .arguments_json = p.arguments ? std::move(p.arguments->str) : std::string{},
            }
        );
    }
    return out;
}

auto decode_request(std::string_view frame)
    -> std::expected<jsonrpc_incoming_request, std::string> {
    auto req = read_lenient<jsonrpc_incoming_request>(frame);
    if (!req) {
        return std::unexpected(req.error());
    }
    if (req->jsonrpc != "2.0") {
        return std::unexpected(std::string{"jsonrpc field missing or != \"2.0\""});
    }
    if (req->method.empty()) {
        return std::unexpected(std::string{"jsonrpc request missing method"});
    }
    return req;
}

auto encode_response_with_result(std::int64_t id, std::string_view result_json)
    -> std::expected<std::string, std::string> {
    if (result_json.find('\n') != std::string_view::npos) {
        return std::unexpected(std::string{"result_json must not contain newline"});
    }
    std::string out;
    out.reserve(result_json.size() + 48U);
    out.append(R"({"jsonrpc":"2.0",)");
    append_id(out, id);
    out.append(R"(,"result":)");
    out.append(result_json);
    out.push_back('}');
    return out;
}

auto encode_response_with_error(std::int64_t id, std::int64_t code, std::string_view message)
    -> std::expected<std::string, std::string> {
    std::string out;
    out.reserve(message.size() + 64U);
    out.append(R"({"jsonrpc":"2.0",)");
    append_id(out, id);
    out.append(R"(,"error":{"code":)");
    append_int64(out, code);
    out.append(R"(,"message":)");
    append_json_string(out, message);
    out.append("}}");
    return out;
}

} // namespace glove::mcp::codec
