#include "glove/audit/event.hpp"
#include "glove/audit/sink.hpp"
#include "glove/detail/unique_fd.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace glove::audit {

namespace {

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

auto system_error(std::string_view operation) -> std::string {
    return std::string{operation} + ": " +
           std::error_code{errno, std::generic_category()}.message();
}

auto write_all(int descriptor, std::string_view bytes) -> std::expected<void, std::string> {
    while (!bytes.empty()) {
        const auto written = ::write(descriptor, bytes.data(), bytes.size());
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return std::unexpected(system_error("write audit event"));
        }
        bytes.remove_prefix(static_cast<std::size_t>(written));
    }
    return {};
}

auto status_name(glove::mcp::tool_call_status s) -> std::string_view {
    using glove::mcp::tool_call_status;
    switch (s) {
    case tool_call_status::ok:
        return "ok";
    case tool_call_status::tool_not_found:
        return "tool_not_found";
    case tool_call_status::invalid_arguments:
        return "invalid_arguments";
    case tool_call_status::execution_error:
        return "execution_error";
    case tool_call_status::transport_error:
        return "transport_error";
    }
    return "unknown";
}

auto action_name(action a) -> std::string_view {
    switch (a) {
    case action::list_tools:
        return "list_tools";
    case action::call_tool:
        return "call_tool";
    case action::initialize:
        return "initialize";
    case action::agent_launch:
        return "agent_launch";
    case action::agent_exit:
        return "agent_exit";
    case action::egress:
        return "egress";
    case action::observation:
        return "observation";
    case action::local_service:
        return "local_service";
    case action::control:
        return "control";
    case action::sandbox_denial:
        return "sandbox_denial";
    }
    return "unknown";
}

// Encodes one flat JSONL event record directly without intermediate string
// copies. Field names are deliberately stable so downstream log shippers do not
// break on internal renames.
auto encode_jsonl_event(const event& e) -> std::string {
    const std::string_view act = action_name(e.what);
    const std::string_view stat = status_name(e.status);
    const auto timestamp_ns =
        std::chrono::duration_cast<std::chrono::nanoseconds>(e.at.time_since_epoch()).count();
    const auto latency_ns = e.latency.count();

    std::string out;
    out.reserve(
        128U + act.size() + e.tool_name.size() + e.arguments_json.size() + stat.size() +
        e.error_message.size()
    );
    out.append(R"({"action":)");
    append_json_string(out, act);
    out.append(R"(,"tool":)");
    append_json_string(out, e.tool_name);
    out.append(R"(,"arguments":)");
    append_json_string(out, e.arguments_json);
    out.append(R"(,"status":)");
    append_json_string(out, stat);
    out.append(R"(,"error":)");
    append_json_string(out, e.error_message);
    out.append(R"(,"timestamp_ns":)");
    append_int64(out, timestamp_ns);
    out.append(R"(,"latency_ns":)");
    append_int64(out, latency_ns);
    out.append("}\n");
    return out;
}

// Drop the oldest complete records until `incoming` bytes fit under the
// configured cap, and return the exact physical byte count of the
// truncated journal. Only the newest `cap` bytes of the journal are ever
// read, so this cannot scan an unbounded file. The retained region is a
// contiguous run of newline-terminated complete records ending at the
// journal's last newline: a trailing partial record, blank lines, and
// any line that extends left of the bounded read window are never
// retained, and the returned byte count includes every newline so the
// caller's accounting tracks the physical file exactly. The file
// descriptor stays O_APPEND: after ftruncate(0) the next write lands at
// offset 0.
static auto truncate_oldest(
    int descriptor,
    const jsonl_sink_limits& limits,
    std::uint64_t physical_bytes,
    std::uint64_t incoming
) -> std::expected<std::uint64_t, std::string> {
    const auto keep_budget =
        limits.max_file_bytes > incoming ? limits.max_file_bytes - incoming : 0U;
    const auto window =
        static_cast<std::size_t>(std::min<std::uint64_t>(physical_bytes, limits.max_file_bytes));
    std::string tail(window, '\0');
    std::size_t consumed = 0;
    while (consumed < tail.size()) {
        const auto result = ::pread(
            descriptor,
            tail.data() + consumed,
            tail.size() - consumed,
            static_cast<off_t>(physical_bytes - window + consumed)
        );
        if (result < 0 && errno == EINTR) {
            continue;
        }
        if (result <= 0) {
            return std::unexpected(system_error("read audit journal for truncation"));
        }
        consumed += static_cast<std::size_t>(result);
    }
    const auto window_offset = static_cast<std::uint64_t>(physical_bytes - window);
    std::size_t keep_from = tail.size();
    std::uint64_t kept_bytes = 0;
    const auto last_newline = tail.rfind('\n');
    if (last_newline != std::string::npos) {
        // A trailing partial record (no terminating newline) is dropped.
        keep_from = last_newline + 1U;
        std::size_t line_end = last_newline;
        while (true) {
            const auto start_newline =
                line_end == 0U ? std::string::npos : tail.rfind('\n', line_end - 1U);
            if (start_newline == std::string::npos && window_offset != 0U) {
                // The oldest candidate line extends left of the bounded
                // read window, so it is not provably complete.
                break;
            }
            const std::size_t line_start =
                start_newline == std::string::npos ? 0U : start_newline + 1U;
            const std::size_t line_bytes = line_end - line_start + 1U;
            if (line_bytes == 1U) {
                // Blank line: never retained, and retention stops here
                // so the kept region stays contiguous without blanks.
                break;
            }
            if (kept_bytes + line_bytes > keep_budget) {
                break;
            }
            kept_bytes += line_bytes;
            keep_from = line_start;
            if (start_newline == std::string::npos) {
                break;
            }
            line_end = start_newline;
        }
    }
    if (::ftruncate(descriptor, 0) != 0) {
        return std::unexpected(system_error("truncate audit journal"));
    }
    if (kept_bytes != 0) {
        const std::string_view retained{tail.data() + keep_from, kept_bytes};
        if (auto written = write_all(descriptor, retained); !written) {
            return std::unexpected(written.error());
        }
    }
    return kept_bytes;
}

class jsonl_sink final : public sink {
public:
    explicit jsonl_sink(
        glove::detail::unique_fd descriptor, jsonl_sink_limits limits, std::uint64_t current_bytes
    )
        : descriptor_{std::move(descriptor)}, limits_{limits}, current_bytes_{current_bytes} {}

    auto record(const event& e) -> std::expected<void, std::string> override {
        const std::string encoded = encode_jsonl_event(e);

        std::scoped_lock lock{mu_};
        if (limits_.max_file_bytes != 0) {
            if (encoded.size() > limits_.max_file_bytes) {
                // Hard cap: a single event whose encoded form can never fit
                // under the cap is dropped with a structured operator note
                // instead of pushing the journal past its configured bound.
                std::fprintf(
                    stderr,
                    "gloved: audit event %s dropped: encoded %llu bytes exceeds journal cap %llu"
                    " bytes\n",
                    e.tool_name.c_str(),
                    static_cast<unsigned long long>(encoded.size()),
                    static_cast<unsigned long long>(limits_.max_file_bytes)
                );
                return {};
            }
            if (current_bytes_ + encoded.size() > limits_.max_file_bytes) {
                if (auto truncated =
                        truncate_oldest(descriptor_.get(), limits_, current_bytes_, encoded.size());
                    !truncated) {
                    return std::unexpected(truncated.error());
                } else {
                    current_bytes_ = *truncated;
                }
            }
        }
        if (auto written = write_all(descriptor_.get(), encoded); !written) {
            return written;
        }
        current_bytes_ += encoded.size();
        if (::fsync(descriptor_.get()) != 0) {
            return std::unexpected(system_error("sync audit event"));
        }
        return {};
    }

private:
    std::mutex mu_;
    glove::detail::unique_fd descriptor_;
    jsonl_sink_limits limits_;
    std::uint64_t current_bytes_ = 0;
};

} // namespace

auto make_jsonl_sink(const std::filesystem::path& path, jsonl_sink_limits limits)
    -> std::expected<std::shared_ptr<sink>, std::string> {
    if (!path.is_absolute() || path == path.root_path() || path.lexically_normal() != path) {
        return std::unexpected(std::string{"jsonl_sink: path must be dedicated and absolute"});
    }
    // O_RDWR (not O_WRONLY): the bounded policy must read the journal back to
    // truncate its oldest records.
    glove::detail::unique_fd descriptor{
        ::open( // NOLINT(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
            path.c_str(), O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600
        )
    };
    if (!descriptor) {
        return std::unexpected(system_error("open audit journal"));
    }
    struct stat metadata{};
    if (::fstat(descriptor.get(), &metadata) != 0) {
        return std::unexpected(system_error("inspect audit journal"));
    }
    if (S_ISREG(metadata.st_mode) && metadata.st_nlink == 0) {
        return std::unexpected(std::string{jsonl_sink_removed});
    }
    if (!S_ISREG(metadata.st_mode) || metadata.st_uid != ::geteuid() || metadata.st_nlink != 1 ||
        (static_cast<unsigned int>(metadata.st_mode) & 0777U) != 0600U) {
        return std::unexpected(
            std::string{"audit journal must be an owner-only single-link regular file"}
        );
    }
    while (::flock(descriptor.get(), LOCK_EX | LOCK_NB) != 0) {
        if (errno == EINTR) {
            continue;
        }
        const auto error = errno == EWOULDBLOCK || errno == EAGAIN
                               ? std::string{jsonl_sink_busy}
                               : system_error("lock audit journal");
        return std::unexpected(error);
    }
    // open, fstat and flock are separate calls. Another launch's retention
    // pass may have locked, unlinked and released this file between them, and
    // a sink on a file with no name loses every record when it closes. The
    // lock is held now, and retention unlinks only what it could lock, so
    // this answer cannot change. Model: formal/AuditJournal.tla.
    struct stat locked{};
    if (::fstat(descriptor.get(), &locked) != 0) {
        return std::unexpected(system_error("inspect audit journal"));
    }
    if (locked.st_nlink != 1) {
        const auto error =
            locked.st_nlink == 0
                ? std::string{jsonl_sink_removed}
                : std::string{"audit journal must be an owner-only single-link regular file"};
        return std::unexpected(error);
    }
    auto physical_bytes = static_cast<std::uint64_t>(metadata.st_size);
    if (limits.max_file_bytes != 0 && physical_bytes > limits.max_file_bytes) {
        // A pre-existing oversized journal is bounded to the cap with a
        // bounded read before the sink accepts any event; construction never
        // records an unrestricted size that the first truncation would have
        // to allocate wholesale.
        auto bounded = truncate_oldest(descriptor.get(), limits, physical_bytes, 0);
        if (!bounded) {
            return std::unexpected(std::string{"bound audit journal to cap: "} + bounded.error());
        }
        physical_bytes = *bounded;
    }
    return std::make_shared<jsonl_sink>(std::move(descriptor), limits, physical_bytes);
}

} // namespace glove::audit
