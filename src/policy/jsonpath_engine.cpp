#include "glove/detail/transparent_string_map.hpp"
#include "glove/policy/decision.hpp"
#include "glove/policy/engine.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace glove::policy {

namespace {

constexpr std::size_t max_json_depth = 32;

[[nodiscard]] auto is_digit(char ch) noexcept -> bool {
    return ch >= '0' && ch <= '9';
}

[[nodiscard]] auto hex_value(char ch) noexcept -> int {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

void append_utf8(std::string& out, std::uint32_t codepoint) {
    if (codepoint <= 0x7FU) {
        out.push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (codepoint >> 6U)));
        out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
    } else if (codepoint <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (codepoint >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (codepoint >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((codepoint >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
    }
}

enum class scan_status : std::uint8_t {
    ok,
    not_object,
    invalid_json,
};

// Bounded RFC 8259 JSON scanner that validates the entire untrusted argument
// payload without constructing a DOM, invoking `on_member(key, value_is_string,
// value_view)` for each top-level object member. Unescaped strings are passed
// as zero-copy views directly into `input_`.
class bounded_json_scanner {
public:
    explicit bounded_json_scanner(std::string_view input) noexcept : input_{input} {}

    template<typename OnMember>
    [[nodiscard]] auto scan_top_level_object(OnMember&& on_member) -> scan_status {
        skip_ws();
        if (pos_ >= input_.size()) {
            return scan_status::invalid_json;
        }
        if (input_[pos_] != '{') {
            if (!skip_value(0)) {
                return scan_status::invalid_json;
            }
            skip_ws();
            return pos_ == input_.size() ? scan_status::not_object : scan_status::invalid_json;
        }

        ++pos_; // '{'
        skip_ws();
        if (pos_ >= input_.size()) {
            return scan_status::invalid_json;
        }
        if (input_[pos_] == '}') {
            ++pos_;
            skip_ws();
            return pos_ == input_.size() ? scan_status::ok : scan_status::invalid_json;
        }

        std::string key_scratch;
        std::string value_scratch;
        while (true) {
            skip_ws();
            std::string_view key;
            if (!parse_string(key, &key_scratch)) {
                return scan_status::invalid_json;
            }
            skip_ws();
            if (pos_ >= input_.size() || input_[pos_] != ':') {
                return scan_status::invalid_json;
            }
            ++pos_;
            skip_ws();
            if (pos_ >= input_.size()) {
                return scan_status::invalid_json;
            }

            if (input_[pos_] == '"') {
                std::string_view value;
                if (!parse_string(value, &value_scratch)) {
                    return scan_status::invalid_json;
                }
                on_member(key, true, value);
            } else {
                if (!skip_value(1)) {
                    return scan_status::invalid_json;
                }
                on_member(key, false, std::string_view{});
            }

            skip_ws();
            if (pos_ >= input_.size()) {
                return scan_status::invalid_json;
            }
            if (input_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (input_[pos_] == '}') {
                ++pos_;
                break;
            }
            return scan_status::invalid_json;
        }

        skip_ws();
        return pos_ == input_.size() ? scan_status::ok : scan_status::invalid_json;
    }

private:
    void skip_ws() noexcept {
        while (pos_ < input_.size()) {
            const char ch = input_[pos_];
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    [[nodiscard]] auto parse_hex4(std::uint32_t& out) noexcept -> bool {
        if (input_.size() - pos_ < 4U) {
            return false;
        }
        std::uint32_t code = 0;
        for (std::size_t i = 0; i < 4U; ++i) {
            const int digit = hex_value(input_[pos_++]);
            if (digit < 0) {
                return false;
            }
            code = (code << 4U) | static_cast<std::uint32_t>(digit);
        }
        out = code;
        return true;
    }

    [[nodiscard]] auto parse_string(std::string_view& out, std::string* decode_buf) -> bool {
        if (pos_ >= input_.size() || input_[pos_] != '"') {
            return false;
        }
        ++pos_;
        const std::size_t content_start = pos_;
        bool escaped = false;

        while (pos_ < input_.size()) {
            const auto ch = static_cast<unsigned char>(input_[pos_]);
            if (ch == '"') {
                if (!escaped) {
                    out = input_.substr(content_start, pos_ - content_start);
                } else if (decode_buf != nullptr) {
                    out = *decode_buf;
                } else {
                    out = {};
                }
                ++pos_;
                return true;
            }
            if (ch < 0x20U) {
                return false;
            }
            if (ch == '\\') {
                if (!escaped && decode_buf != nullptr) {
                    decode_buf->assign(input_.data() + content_start, pos_ - content_start);
                }
                escaped = true;
                ++pos_;
                if (pos_ >= input_.size()) {
                    return false;
                }
                const char esc = input_[pos_++];
                switch (esc) {
                case '"':
                case '\\':
                case '/':
                    if (decode_buf != nullptr) {
                        decode_buf->push_back(esc);
                    }
                    break;
                case 'b':
                    if (decode_buf != nullptr) {
                        decode_buf->push_back('\b');
                    }
                    break;
                case 'f':
                    if (decode_buf != nullptr) {
                        decode_buf->push_back('\f');
                    }
                    break;
                case 'n':
                    if (decode_buf != nullptr) {
                        decode_buf->push_back('\n');
                    }
                    break;
                case 'r':
                    if (decode_buf != nullptr) {
                        decode_buf->push_back('\r');
                    }
                    break;
                case 't':
                    if (decode_buf != nullptr) {
                        decode_buf->push_back('\t');
                    }
                    break;
                case 'u': {
                    std::uint32_t code = 0;
                    if (!parse_hex4(code)) {
                        return false;
                    }
                    if (code >= 0xD800U && code <= 0xDBFFU) {
                        if (input_.size() - pos_ < 2U || input_[pos_] != '\\' ||
                            input_[pos_ + 1U] != 'u') {
                            return false;
                        }
                        pos_ += 2U;
                        std::uint32_t low = 0;
                        if (!parse_hex4(low) || low < 0xDC00U || low > 0xDFFFU) {
                            return false;
                        }
                        code = 0x10000U + (((code - 0xD800U) << 10U) | (low - 0xDC00U));
                    } else if (code >= 0xDC00U && code <= 0xDFFFU) {
                        return false;
                    }
                    if (decode_buf != nullptr) {
                        append_utf8(*decode_buf, code);
                    }
                    break;
                }
                default:
                    return false;
                }
            } else {
                if (escaped && decode_buf != nullptr) {
                    decode_buf->push_back(static_cast<char>(ch));
                }
                ++pos_;
            }
        }
        return false;
    }

    [[nodiscard]] auto skip_number() noexcept -> bool {
        if (pos_ < input_.size() && input_[pos_] == '-') {
            ++pos_;
        }
        if (pos_ >= input_.size()) {
            return false;
        }
        if (input_[pos_] == '0') {
            ++pos_;
        } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
            ++pos_;
            while (pos_ < input_.size() && is_digit(input_[pos_])) {
                ++pos_;
            }
        } else {
            return false;
        }
        if (pos_ < input_.size() && input_[pos_] == '.') {
            ++pos_;
            if (pos_ >= input_.size() || !is_digit(input_[pos_])) {
                return false;
            }
            while (pos_ < input_.size() && is_digit(input_[pos_])) {
                ++pos_;
            }
        }
        if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= input_.size() || !is_digit(input_[pos_])) {
                return false;
            }
            while (pos_ < input_.size() && is_digit(input_[pos_])) {
                ++pos_;
            }
        }
        return true;
    }

    [[nodiscard]] auto skip_literal(std::string_view literal) noexcept -> bool {
        if (input_.size() - pos_ < literal.size() ||
            input_.substr(pos_, literal.size()) != literal) {
            return false;
        }
        pos_ += literal.size();
        return true;
    }

    [[nodiscard]] auto skip_value(std::size_t depth) -> bool {
        if (depth > max_json_depth) {
            return false;
        }
        skip_ws();
        if (pos_ >= input_.size()) {
            return false;
        }
        switch (input_[pos_]) {
        case '"': {
            std::string_view ignored;
            return parse_string(ignored, nullptr);
        }
        case '{':
            return skip_object(depth + 1U);
        case '[':
            return skip_array(depth + 1U);
        case 't':
            return skip_literal("true");
        case 'f':
            return skip_literal("false");
        case 'n':
            return skip_literal("null");
        default:
            return skip_number();
        }
    }

    [[nodiscard]] auto skip_object(std::size_t depth) -> bool {
        if (depth > max_json_depth) {
            return false;
        }
        ++pos_; // '{'
        skip_ws();
        if (pos_ >= input_.size()) {
            return false;
        }
        if (input_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (true) {
            skip_ws();
            std::string_view ignored_key;
            if (!parse_string(ignored_key, nullptr)) {
                return false;
            }
            skip_ws();
            if (pos_ >= input_.size() || input_[pos_] != ':') {
                return false;
            }
            ++pos_;
            if (!skip_value(depth)) {
                return false;
            }
            skip_ws();
            if (pos_ >= input_.size()) {
                return false;
            }
            if (input_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (input_[pos_] == '}') {
                ++pos_;
                return true;
            }
            return false;
        }
    }

    [[nodiscard]] auto skip_array(std::size_t depth) -> bool {
        if (depth > max_json_depth) {
            return false;
        }
        ++pos_; // '['
        skip_ws();
        if (pos_ >= input_.size()) {
            return false;
        }
        if (input_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (true) {
            if (!skip_value(depth)) {
                return false;
            }
            skip_ws();
            if (pos_ >= input_.size()) {
                return false;
            }
            if (input_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (input_[pos_] == ']') {
                ++pos_;
                return true;
            }
            return false;
        }
    }

    std::string_view input_;
    std::size_t pos_ = 0;
};

struct rule_state {
    bool seen = false;
    bool not_string = false;
    bool prefix_failed = false;
};

[[nodiscard]] auto join_reason(
    std::string_view a,
    std::string_view b,
    std::string_view c = {},
    std::string_view d = {},
    std::string_view e = {}
) -> std::string {
    std::string out;
    out.reserve(a.size() + b.size() + c.size() + d.size() + e.size());
    out.append(a);
    out.append(b);
    out.append(c);
    out.append(d);
    out.append(e);
    return out;
}

class jsonpath_engine final : public engine {
public:
    explicit jsonpath_engine(jsonpath_options opts) : default_decision_{opts.default_decision} {
        deny_.reserve(opts.deny.size());
        for (auto& name : opts.deny) {
            deny_.insert(std::move(name));
        }
        allow_.reserve(opts.allow.size());
        for (auto& name : opts.allow) {
            allow_.insert(std::move(name));
        }
        for (auto& rule : opts.prefix_rules) {
            auto tool = rule.tool_name;
            rules_by_tool_[std::move(tool)].push_back(std::move(rule));
        }
    }

    auto check(std::string_view tool_name, std::string_view arguments_json) const
        -> outcome override {
        if (deny_.contains(tool_name)) {
            return outcome{
                .verdict = decision::deny,
                .reason = join_reason("tool '", tool_name, "' is in deny list"),
            };
        }

        const bool name_allowed = allow_.contains(tool_name);
        if (!name_allowed) {
            if (default_decision_ == decision::allow) {
                return outcome{
                    .verdict = decision::allow,
                    .reason = std::string{"default allow"},
                };
            }
            return outcome{
                .verdict = decision::deny,
                .reason = join_reason("tool '", tool_name, "' not in allow list (default deny)"),
            };
        }

        // Tool is allowed by name. Now apply any argument-level rules
        // that target this tool. Absent rules -> allow.
        const auto rules_it = rules_by_tool_.find(tool_name);
        if (rules_it == rules_by_tool_.end() || rules_it->second.empty()) {
            return outcome{
                .verdict = decision::allow,
                .reason = join_reason("tool '", tool_name, "' allowed by name"),
            };
        }
        const auto& rules = rules_it->second;

        // Avoid heap allocation for the common case of <= 8 rules per tool.
        std::array<rule_state, 8> inline_states{};
        std::vector<rule_state> overflow_states;
        std::span<rule_state> states;
        if (rules.size() <= inline_states.size()) {
            states = std::span<rule_state>{inline_states.data(), rules.size()};
        } else {
            overflow_states.resize(rules.size());
            states = overflow_states;
        }

        // Validate the entire JSON payload before deciding. Every occurrence of
        // a governed field must satisfy its rule so duplicate-key smuggling
        // cannot bypass downstream first-wins or last-wins parsers.
        bounded_json_scanner scanner{arguments_json};
        const auto status = scanner.scan_top_level_object(
            [&](std::string_view key, bool is_string, std::string_view value) {
                for (std::size_t i = 0; i < rules.size(); ++i) {
                    if (rules[i].field != key) {
                        continue;
                    }
                    states[i].seen = true;
                    if (!is_string) {
                        states[i].not_string = true;
                    } else if (!matches_prefix(value, rules[i].required_prefix)) {
                        states[i].prefix_failed = true;
                    }
                }
            }
        );

        if (status == scan_status::invalid_json) {
            return outcome{
                .verdict = decision::deny,
                .reason = std::string{"argument JSON unparseable"},
            };
        }
        if (status == scan_status::not_object) {
            return outcome{
                .verdict = decision::deny,
                .reason = std::string{"arguments must be a JSON object"},
            };
        }

        for (std::size_t i = 0; i < rules.size(); ++i) {
            if (!states[i].seen) {
                return outcome{
                    .verdict = decision::deny,
                    .reason = join_reason("argument '", rules[i].field, "' missing"),
                };
            }
            if (states[i].not_string) {
                return outcome{
                    .verdict = decision::deny,
                    .reason = join_reason("argument '", rules[i].field, "' is not a string"),
                };
            }
            if (states[i].prefix_failed) {
                return outcome{
                    .verdict = decision::deny,
                    .reason = join_reason(
                        "argument '",
                        rules[i].field,
                        "' must start with '",
                        rules[i].required_prefix,
                        "'"
                    ),
                };
            }
        }

        return outcome{
            .verdict = decision::allow,
            .reason = join_reason("tool '", tool_name, "' passed all argument rules"),
        };
    }

    auto visible(std::string_view tool_name) const -> bool override {
        return !deny_.contains(tool_name) &&
               (allow_.contains(tool_name) || default_decision_ == decision::allow);
    }

private:
    static auto starts_with(std::string_view s, std::string_view prefix) -> bool {
        return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
    }

    static auto canonical_or_lexical(const std::filesystem::path& path) -> std::filesystem::path {
        auto input = path;
        if (input != input.root_path() && !input.has_filename()) {
            input = input.parent_path();
        }
        std::error_code ec;
        auto canonical = std::filesystem::weakly_canonical(input, ec);
        return ec ? input.lexically_normal() : canonical.lexically_normal();
    }

    static auto
    path_within(const std::filesystem::path& candidate, const std::filesystem::path& root) -> bool {
        const auto normal_candidate = canonical_or_lexical(candidate);
        const auto normal_root = canonical_or_lexical(root);
        const auto mismatch = std::mismatch(
            normal_root.begin(), normal_root.end(), normal_candidate.begin(), normal_candidate.end()
        );
        if (mismatch.first != normal_root.end()) {
            return false;
        }
        // weakly_canonical() resolves only components that exist. A dangling
        // leaf symlink, and a self-loop that falls back to the lexical form,
        // therefore compare as an in-grant name while a host-side open() follows
        // the link out of the grant. Refuse any symlink in the unresolved tail;
        // a component that does not exist ends the resolvable chain.
        std::error_code ec;
        auto current = normal_root;
        for (const auto& part : normal_candidate.lexically_relative(normal_root)) {
            if (part == ".") {
                continue;
            }
            if (part == "..") {
                return false;
            }
            current /= part;
            const auto status = std::filesystem::symlink_status(current, ec);
            if (ec) {
                // An absent component ends the resolvable chain; nothing below
                // it can redirect. Any other error fails closed.
                return ec == std::errc::no_such_file_or_directory;
            }
            if (std::filesystem::is_symlink(status)) {
                return false;
            }
        }
        return true;
    }

    // Absolute prefixes are filesystem boundaries, not byte prefixes. This
    // rejects sibling-prefix tricks, parent traversal, and existing symlink
    // escapes. Other values retain ordinary string-prefix semantics.
    static auto matches_prefix(std::string_view value, std::string_view prefix) -> bool {
        if (!prefix.empty() && prefix.front() == '/') {
            if (value.empty() || value.front() != '/') {
                return false;
            }
            return path_within(std::filesystem::path{value}, std::filesystem::path{prefix});
        }
        return starts_with(value, prefix);
    }

    decision default_decision_ = decision::deny;
    glove::detail::transparent_string_set deny_;
    glove::detail::transparent_string_set allow_;
    glove::detail::transparent_string_map<std::vector<argument_prefix_rule>> rules_by_tool_;
};

} // namespace

auto make_jsonpath_engine(jsonpath_options opts) -> std::unique_ptr<engine> {
    return std::make_unique<jsonpath_engine>(std::move(opts));
}

} // namespace glove::policy
