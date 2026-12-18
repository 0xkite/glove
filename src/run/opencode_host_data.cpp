#include "opencode_host_data.hpp"

#include "glove/run/pi_host_config.hpp"

#include "provider_share_common.hpp"

#include <fcntl.h>
#include <glaze/glaze.hpp>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

extern char** environ;

namespace glove::run::detail {
namespace {

namespace fs = std::filesystem;

constexpr std::size_t max_host_config_bytes = 4U * 1024U * 1024U;
constexpr std::size_t max_catalog_base64_bytes = 4U * 1024U * 1024U;
constexpr std::size_t max_catalog_json_bytes = 32U * 1024U * 1024U;
constexpr std::size_t max_export_bytes = 256U * 1024U;

auto is_usable_executable(const fs::path& candidate) -> bool {
    std::error_code ec;
    return fs::is_regular_file(candidate, ec) && !ec && ::access(candidate.c_str(), X_OK) == 0;
}

auto resolve_from_path(std::string_view name, const std::vector<fs::path>& known_candidates)
    -> fs::path {
    for (const auto& candidate : known_candidates) {
        if (is_usable_executable(candidate)) {
            return candidate;
        }
    }
    const char* path_env = std::getenv("PATH");
    if (path_env == nullptr || *path_env == '\0') {
        return {};
    }
    std::string_view rest{path_env};
    while (!rest.empty()) {
        const auto colon = rest.find(':');
        const std::string_view dir = colon == std::string_view::npos ? rest : rest.substr(0, colon);
        if (!dir.empty()) {
            const fs::path candidate = fs::path{dir} / fs::path{name};
            if (is_usable_executable(candidate)) {
                return candidate;
            }
        }
        if (colon == std::string_view::npos) {
            break;
        }
        rest.remove_prefix(colon + 1);
    }
    return {};
}

auto home_binary_candidates(const fs::path& home, std::string_view name) -> std::vector<fs::path> {
    std::vector<fs::path> out;
    if (!home.empty()) {
        out.push_back(home / ".opencode" / "bin" / fs::path{name});
        out.push_back(home / ".local" / "bin" / fs::path{name});
    }
    out.push_back(fs::path{"/opt/homebrew/bin"} / fs::path{name});
    out.push_back(fs::path{"/usr/local/bin"} / fs::path{name});
    out.push_back(fs::path{"/usr/bin"} / fs::path{name});
    return out;
}

auto normalized_path(const fs::path& path) -> fs::path {
    std::error_code ec;
    auto resolved = fs::weakly_canonical(path, ec);
    auto out = (ec ? path : resolved).lexically_normal();
    while (!out.has_filename() && out != out.root_path()) {
        out = out.parent_path();
    }
    return out;
}

auto add_guarded(std::vector<fs::path>& guarded, const fs::path& path) {
    if (path.empty()) {
        return;
    }
    const auto normalized = normalized_path(path);
    if (std::ranges::find(guarded, normalized) == guarded.end()) {
        guarded.push_back(normalized);
    }
}

// Follow one symlink for a guarded config/store file and guard the folder that
// is actually read, as a later launch could otherwise follow a changed link.
auto guard_file_and_target(std::vector<fs::path>& guarded, const fs::path& path) {
    if (path.empty()) {
        return;
    }
    add_guarded(guarded, path.parent_path());
    std::error_code ec;
    const auto canonical = fs::canonical(path, ec);
    if (!ec && canonical.has_parent_path()) {
        add_guarded(guarded, canonical.parent_path());
    }
}

auto system_message(int error_number) -> std::string {
    return std::error_code{error_number, std::generic_category()}.message();
}

auto read_bounded_file(const fs::path& path, std::size_t limit)
    -> std::expected<std::string, std::string> {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return std::unexpected(
            "cannot read " + printable(path.string()) + ": " + system_message(errno)
        );
    }
    std::string text;
    std::array<char, 8192> chunk{};
    while (text.size() <= limit) {
        const ::ssize_t n = ::read(fd, chunk.data(), chunk.size());
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            const int error_number = errno;
            (void)::close(fd);
            return std::unexpected(
                "cannot read " + printable(path.string()) + ": " + system_message(error_number)
            );
        }
        if (n == 0) {
            break;
        }
        text.append(chunk.data(), static_cast<std::size_t>(n));
    }
    (void)::close(fd);
    if (text.size() > limit) {
        return std::unexpected(printable(path.string()) + " exceeds the size limit");
    }
    return text;
}

auto write_file_0600(const fs::path& path, std::string_view text)
    -> std::expected<void, std::string> {
    const auto tmp = path.string() + ".tmp." + std::to_string(::getpid());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return std::unexpected("cannot create " + printable(tmp) + ": " + system_message(errno));
    }
    std::size_t written = 0;
    bool ok = true;
    while (written < text.size()) {
        const ::ssize_t n = ::write(fd, text.data() + written, text.size() - written);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            ok = false;
            break;
        }
        written += static_cast<std::size_t>(n);
    }
    (void)::fchmod(fd, 0600);
    (void)::close(fd);
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0) {
        (void)::unlink(tmp.c_str());
        return std::unexpected("cannot write " + printable(path.string()));
    }
    return {};
}

// Run one host helper with an argv array (no shell), no inherited stdin or
// stderr, and a bounded stdout read with an absolute deadline. The child gets
// only the fixed arguments given here. A timeout or oversized output kills it.
auto run_capture(
    const fs::path& executable,
    const std::vector<std::string>& arguments,
    std::chrono::milliseconds timeout,
    std::size_t max_output
) -> std::expected<std::string, std::string> {
    int pipe_fds[2] = {-1, -1};
    if (::pipe(pipe_fds) != 0) {
        return std::unexpected("cannot create pipe: " + system_message(errno));
    }
    posix_spawn_file_actions_t actions{};
    if (const int rc = ::posix_spawn_file_actions_init(&actions); rc != 0) {
        (void)::close(pipe_fds[0]);
        (void)::close(pipe_fds[1]);
        return std::unexpected("cannot prepare spawn: " + system_message(rc));
    }
    bool actions_ok = true;
    actions_ok = actions_ok && ::posix_spawn_file_actions_addopen(
                                   &actions, STDIN_FILENO, "/dev/null", O_RDONLY | O_CLOEXEC, 0
                               ) == 0;
    actions_ok =
        actions_ok && ::posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDOUT_FILENO) == 0;
    actions_ok = actions_ok && ::posix_spawn_file_actions_addopen(
                                   &actions, STDERR_FILENO, "/dev/null", O_WRONLY | O_CLOEXEC, 0
                               ) == 0;
    actions_ok = actions_ok && ::posix_spawn_file_actions_addclose(&actions, pipe_fds[0]) == 0;
    actions_ok = actions_ok && ::posix_spawn_file_actions_addclose(&actions, pipe_fds[1]) == 0;
    if (!actions_ok) {
        (void)::posix_spawn_file_actions_destroy(&actions);
        (void)::close(pipe_fds[0]);
        (void)::close(pipe_fds[1]);
        return std::unexpected(std::string{"cannot prepare spawn actions"});
    }

    std::vector<std::string> owned;
    owned.reserve(arguments.size() + 1U);
    owned.push_back(executable.string());
    owned.insert(owned.end(), arguments.begin(), arguments.end());
    std::vector<char*> argv;
    argv.reserve(owned.size() + 1U);
    for (auto& value : owned) {
        argv.push_back(value.data());
    }
    argv.push_back(nullptr);
    ::pid_t child = -1;
    const int spawned =
        ::posix_spawn(&child, executable.c_str(), &actions, nullptr, argv.data(), environ);
    (void)::posix_spawn_file_actions_destroy(&actions);
    (void)::close(pipe_fds[1]);
    if (spawned != 0) {
        (void)::close(pipe_fds[0]);
        return std::unexpected(
            "cannot start " + printable(executable.filename().string()) + ": " +
            system_message(spawned)
        );
    }

    const int flags = ::fcntl(pipe_fds[0], F_GETFL, 0);
    if (flags >= 0) {
        (void)::fcntl(pipe_fds[0], F_SETFL, flags | O_NONBLOCK);
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::string output;
    bool eof = false;
    bool timed_out = false;
    bool too_large = false;
    while (!eof) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            timed_out = true;
            break;
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int wait_ms = static_cast<int>(std::clamp<std::int64_t>(remaining, 0, 1000));
        pollfd descriptor{pipe_fds[0], POLLIN, 0};
        const int polled = ::poll(&descriptor, 1, wait_ms);
        if (polled < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (polled == 0) {
            continue;
        }
        std::array<char, 65536> chunk{};
        const ::ssize_t n = ::read(pipe_fds[0], chunk.data(), chunk.size());
        if (n > 0) {
            const auto count = static_cast<std::size_t>(n);
            if (output.size() + count > max_output) {
                too_large = true;
                break;
            }
            output.append(chunk.data(), count);
        } else if (n == 0) {
            eof = true;
        } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            break;
        }
    }
    (void)::close(pipe_fds[0]);

    bool killed = false;
    if (timed_out || too_large) {
        (void)::kill(child, SIGKILL);
        killed = true;
    }
    int status = 0;
    bool reaped = false;
    const auto reap_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
    for (;;) {
        const ::pid_t waited = ::waitpid(child, &status, WNOHANG);
        if (waited == child) {
            reaped = true;
            break;
        }
        if (waited < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (std::chrono::steady_clock::now() >= reap_deadline) {
            if (!killed) {
                (void)::kill(child, SIGKILL);
                killed = true;
            }
            while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
            reaped = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    if (!reaped) {
        (void)::kill(child, SIGKILL);
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    }
    if (timed_out) {
        return std::unexpected("timed out");
    }
    if (too_large) {
        return std::unexpected("output exceeded limit");
    }
    if (WIFSIGNALED(status)) {
        return std::unexpected("terminated by signal " + std::to_string(WTERMSIG(status)));
    }
    if (!WIFEXITED(status)) {
        return std::unexpected(std::string{"did not exit normally"});
    }
    if (WEXITSTATUS(status) != 0) {
        return std::unexpected("failed with exit status " + std::to_string(WEXITSTATUS(status)));
    }
    return output;
}

auto base64_decode(std::string_view text) -> std::expected<std::string, std::string> {
    static constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::array<int, 256> table{};
    table.fill(-1);
    for (std::size_t index = 0; index < alphabet.size(); ++index) {
        table[static_cast<unsigned char>(alphabet[index])] = static_cast<int>(index);
    }
    std::string out;
    out.reserve((text.size() / 4U) * 3U);
    std::uint32_t value = 0;
    int bits = -8;
    for (const char character : text) {
        if (character == '=') {
            break;
        }
        if (character == '\n' || character == '\r' || character == ' ' || character == '\t') {
            continue;
        }
        const int digit = table[static_cast<unsigned char>(character)];
        if (digit < 0) {
            return std::unexpected(std::string{"catalog is not base64"});
        }
        value = (value << 6) + static_cast<std::uint32_t>(digit);
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<char>((value >> bits) & 0xFF));
            bits -= 8;
        }
    }
    return out;
}

auto gunzip_text(std::string_view compressed, const fs::path& gunzip)
    -> std::expected<std::string, std::string> {
    static std::uint64_t counter = 0;
    std::error_code temp_ec;
    const auto temp_dir = fs::temp_directory_path(temp_ec);
    if (temp_ec) {
        return std::unexpected("cannot locate a temp directory: " + temp_ec.message());
    }
    const auto temp_path = temp_dir / ("glove-opencode-catalog-" + std::to_string(::getpid()) +
                                       "-" + std::to_string(++counter) + ".gz");
    const int fd =
        ::open(temp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return std::unexpected("cannot create catalog temp file");
    }
    std::size_t written = 0;
    bool ok = true;
    while (written < compressed.size()) {
        const ::ssize_t n = ::write(fd, compressed.data() + written, compressed.size() - written);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            ok = false;
            break;
        }
        written += static_cast<std::size_t>(n);
    }
    (void)::close(fd);
    std::expected<std::string, std::string> result = std::unexpected(std::string{"write failed"});
    if (ok) {
        result = run_capture(
            gunzip, {"-c", temp_path.string()}, std::chrono::seconds{10}, max_catalog_json_bytes
        );
    }
    (void)::unlink(temp_path.c_str());
    return result;
}

// Resolve a fixed, root-owned system helper by name. Host-writable HOME and
// PATH directories must never supply sqlite3/gunzip: a sandbox that can write
// one of them could otherwise plant a helper that runs on the host at the next
// launch.
auto find_system_helper(std::string_view name) -> fs::path {
    for (const auto& directory : {fs::path{"/usr/bin"}, fs::path{"/bin"}}) {
        const auto candidate = directory / fs::path{name};
        std::error_code ec;
        if (!fs::is_regular_file(candidate, ec) || ec) {
            continue;
        }
        struct stat metadata{};
        if (::stat(candidate.c_str(), &metadata) != 0 || metadata.st_uid != 0 ||
            (metadata.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
            ::access(candidate.c_str(), X_OK) != 0) {
            continue;
        }
        return candidate;
    }
    return {};
}

} // namespace

auto resolve_opencode_host_paths(const fs::path& home)
    -> std::expected<opencode_host_paths, std::string> {
    if (home.empty()) {
        return std::unexpected(
            std::string{"OpenCode credential sharing needs HOME to find host OpenCode data"}
        );
    }
    opencode_host_paths paths;
    paths.home = home;
    const auto env_dir = [&](const char* variable, const fs::path& fallback) -> fs::path {
        const char* value = std::getenv(variable);
        if (value != nullptr && *value != '\0') {
            return fs::path{value} / "opencode";
        }
        return fallback;
    };
    paths.config_dir = env_dir("XDG_CONFIG_HOME", home / ".config" / "opencode");
    paths.data_dir = env_dir("XDG_DATA_HOME", home / ".local" / "share" / "opencode");
    const auto jsonc = paths.config_dir / "opencode.jsonc";
    const auto json = paths.config_dir / "opencode.json";
    std::error_code ec;
    if (fs::exists(jsonc, ec) && !ec) {
        paths.config_is_jsonc = true;
        paths.config_file = jsonc;
        guard_file_and_target(paths.guarded_paths, jsonc);
    } else {
        paths.config_file = json;
    }
    add_guarded(paths.guarded_paths, paths.config_dir);
    if (fs::exists(paths.config_file, ec) && !ec) {
        guard_file_and_target(paths.guarded_paths, paths.config_file);
    }
    paths.credential_db = paths.data_dir / "opencode.db";
    add_guarded(paths.guarded_paths, paths.data_dir);
    if (fs::exists(paths.credential_db, ec) && !ec) {
        guard_file_and_target(paths.guarded_paths, paths.credential_db);
    }
    paths.binary = resolve_from_path("opencode", home_binary_candidates(home, "opencode"));
    if (!paths.binary.empty()) {
        add_guarded(paths.guarded_paths, paths.binary.parent_path());
        std::error_code canonical_ec;
        const auto canonical = fs::canonical(paths.binary, canonical_ec);
        if (!canonical_ec && canonical.has_parent_path()) {
            add_guarded(paths.guarded_paths, canonical.parent_path());
        }
    }
    return paths;
}

auto read_opencode_host_config(const opencode_host_paths& paths)
    -> std::expected<std::string, std::string> {
    if (paths.config_is_jsonc) {
        return std::unexpected(
            std::string{"host OpenCode uses opencode.jsonc, which --share-credential does not "
                        "read yet; move the provider settings to opencode.json"}
        );
    }
    std::error_code ec;
    if (!fs::exists(paths.config_file, ec) || ec) {
        return std::string{};
    }
    std::error_code canonical_ec;
    const auto canonical = fs::canonical(paths.config_file, canonical_ec);
    struct stat metadata{};
    if (::stat((canonical_ec ? paths.config_file : canonical).c_str(), &metadata) != 0) {
        return std::unexpected(std::string{"cannot inspect host OpenCode config"});
    }
    if (metadata.st_uid != ::geteuid()) {
        return std::unexpected(std::string{"host OpenCode config is not owned by this user"});
    }
    return read_bounded_file(paths.config_file, max_host_config_bytes);
}

auto read_opencode_host_catalog(const opencode_host_paths& paths) -> std::string {
    std::error_code ec;
    if (!fs::exists(paths.credential_db, ec) || ec) {
        return {};
    }
    struct stat metadata{};
    std::error_code canonical_ec;
    const auto canonical = fs::canonical(paths.credential_db, canonical_ec);
    if (::stat((canonical_ec ? paths.credential_db : canonical).c_str(), &metadata) != 0 ||
        metadata.st_uid != ::geteuid()) {
        return {};
    }
    const auto sqlite = find_system_helper("sqlite3");
    const auto gunzip = find_system_helper("gunzip");
    if (sqlite.empty() || gunzip.empty()) {
        return {};
    }
    auto raw = run_capture(
        sqlite,
        {"-readonly",
         paths.credential_db.string(),
         "select value from kv where key like 'models-dev:%:catalog' "
         "order by length(key) desc, key desc limit 1;"},
        std::chrono::seconds{5},
        max_catalog_base64_bytes
    );
    if (!raw || raw->empty()) {
        return {};
    }
    auto envelope = parse_provider_object(*raw, "OpenCode provider catalog envelope");
    if (!envelope) {
        return {};
    }
    auto encoded = json_string_field(envelope->get_object(), "base");
    if (!encoded || encoded->empty()) {
        return {};
    }
    auto compressed = base64_decode(*encoded);
    if (!compressed) {
        return {};
    }
    auto text = gunzip_text(*compressed, gunzip);
    if (!text) {
        return {};
    }
    return std::move(*text);
}

auto read_opencode_host_auth_export(const opencode_host_paths& paths, std::string_view provider)
    -> std::expected<std::string, std::string> {
    if (paths.binary.empty()) {
        return std::unexpected(
            std::string{"OpenCode executable not found to read its credential store"}
        );
    }
    auto exported = run_capture(
        paths.binary,
        {"auth", "export", std::string{provider}},
        std::chrono::seconds{10},
        max_export_bytes
    );
    if (!exported) {
        return std::unexpected(
            "cannot export the OpenCode credential for provider '" + printable(provider) + "'"
        );
    }
    return exported;
}

auto stage_opencode_shared_provider(
    const fs::path& guest_home,
    std::string_view provider,
    const std::vector<std::string>& key_environment_variables,
    std::string_view base_url
) -> std::expected<fs::path, std::string> {
    if (guest_home.empty()) {
        return std::unexpected(std::string{"OpenCode sharing needs a private sandbox HOME"});
    }
    const auto config_dir = guest_home / ".config" / "opencode";
    std::error_code ec;
    fs::create_directories(config_dir, ec);
    if (ec) {
        return std::unexpected("cannot create the guest OpenCode config directory");
    }
    if (fs::exists(config_dir / "opencode.jsonc", ec) && !ec) {
        return std::unexpected(
            std::string{"guest HOME already has opencode.jsonc; cannot stage the shared provider"}
        );
    }
    const auto config_path = config_dir / "opencode.json";
    glz::generic root{};
    if (fs::exists(config_path, ec) && !ec) {
        auto existing = read_bounded_file(config_path, max_host_config_bytes);
        if (!existing) {
            return std::unexpected(existing.error());
        }
        auto parsed = parse_provider_object(*existing, "guest OpenCode config");
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        root = std::move(*parsed);
    }
    if (!root.is_object()) {
        root = glz::generic::object_t{};
    }
    auto& providers = root["providers"];
    if (!providers.is_object()) {
        if (!providers.holds<glz::generic::null_t>()) {
            return std::unexpected(std::string{"guest OpenCode config providers is not an object"});
        }
        providers = glz::generic::object_t{};
    }
    auto& entry = providers[provider];
    if (!entry.is_object()) {
        if (!entry.holds<glz::generic::null_t>()) {
            return std::unexpected(std::string{"guest OpenCode provider entry is not an object"});
        }
        entry = glz::generic::object_t{};
    }
    auto& env = entry["env"];
    env = glz::generic::array_t{};
    auto& env_list = env.get<glz::generic::array_t>();
    for (const auto& variable : key_environment_variables) {
        glz::generic item{};
        item = variable;
        env_list.push_back(std::move(item));
    }
    auto& settings = entry["settings"];
    if (!settings.is_object()) {
        if (!settings.holds<glz::generic::null_t>()) {
            return std::unexpected(
                std::string{"guest OpenCode provider settings is not an object"}
            );
        }
        settings = glz::generic::object_t{};
    }
    settings["baseURL"] = std::string{base_url};
    std::string serialized;
    if (const auto error = glz::write_json(root, serialized); error) {
        return std::unexpected(std::string{"cannot serialize the guest OpenCode config"});
    }
    serialized.push_back('\n');
    if (auto written = write_file_0600(config_path, serialized); !written) {
        return std::unexpected(written.error());
    }
    return config_path;
}

} // namespace glove::run::detail
