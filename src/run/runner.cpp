#include "glove/run/runner.hpp"

#include "glove/audit/event.hpp"
#include "glove/audit/sink.hpp"
#include "glove/container/profile.hpp"
#include "glove/container/spawner.hpp"
#include "glove/kernel/mcp_extension.hpp"
#include "glove/kernel/registry.hpp"
#include "glove/kernel/server.hpp"
#include "glove/mcp/client.hpp"
#include "glove/mcp/lazy_init.hpp"
#include "glove/mcp/stdio_transport.hpp"
#include "glove/net/credentialed_endpoint.hpp"
#include "glove/net/egress_proxy.hpp"
#include "glove/policy/decision.hpp"
#include "glove/policy/engine.hpp"
#include "glove/reflect/codegen.hpp"
#include "glove/reflect/extension.hpp"
#include "glove/run/launch_profile.hpp"
#include "glove/run/opencode_provider_share.hpp"
#include "glove/run/pi_host_config.hpp"
#include "glove/run/pi_provider_share.hpp"
#include "glove/version.hpp"

#include "audit_journal.hpp"
#include "decoys.hpp"
#include "exit_audit.hpp"
#include "opencode_host_data.hpp"
#include "provider_endpoint.hpp"
#include "secret_resolve.hpp"

#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#if defined(__APPLE__)
#    include "glove/container/denial_telemetry.hpp"

#    include "denial_audit.hpp"
#    include "denial_shadow.hpp"
#    include "denial_trace_writer.hpp"

#    include <mach-o/dyld.h>
#    include <pwd.h>
#endif

extern "C" char** environ;

namespace glove::run {

namespace {

class private_runtime final {
public:
    private_runtime(const private_runtime&) = delete;
    private_runtime& operator=(const private_runtime&) = delete;

    private_runtime(private_runtime&& other) noexcept : root_{std::move(other.root_)} {
        other.root_.clear();
    }

    private_runtime& operator=(private_runtime&&) = delete;

    ~private_runtime() {
        if (!root_.empty()) {
            std::error_code ignored;
            std::filesystem::remove_all(root_, ignored);
        }
    }

    static auto create() -> std::expected<private_runtime, std::string> {
        std::error_code ec;
        auto root = std::filesystem::temp_directory_path(ec);
        if (ec) {
            return std::unexpected(
                std::string{"cannot locate temporary directory: "} + ec.message()
            );
        }
        std::string pattern = (root / "glove-XXXXXX").string();
        if (::mkdtemp(pattern.data()) == nullptr) {
            return std::unexpected(std::string{"mkdtemp: "} + std::strerror(errno));
        }
        return private_runtime{std::filesystem::path{std::move(pattern)}};
    }

    auto root() const -> const std::filesystem::path& { return root_; }

private:
    explicit private_runtime(std::filesystem::path root) : root_{std::move(root)} {}

    std::filesystem::path root_;
};

auto resolve_absolute(std::filesystem::path path) -> std::expected<std::string, std::string> {
    std::error_code ec;
    auto result = std::filesystem::absolute(std::move(path), ec);
    if (ec) {
        return std::unexpected(std::string{"cannot resolve path: "} + ec.message());
    }
    return result.lexically_normal().string();
}

// Glove-managed variables, plus the outer-harness control variables. The
// documented invariant is that the sandboxed child never receives Herdr's
// socket path or binary path; allowing them through `--env` or a profile
// would hand an agent the supervisor's control channel.
auto reserved_environment_name(std::string_view name) -> bool {
    for (const std::string_view reserved : {
             "HOME",
             "TMPDIR",
             "GLOVE_SANDBOXED",
             "HTTPS_PROXY",
             "HTTP_PROXY",
             "ALL_PROXY",
             "HERDR_ENV",
             "HERDR_PANE_ID",
             "HERDR_BIN_PATH",
             "HERDR_SOCKET_PATH",
             "HERDR_AGENT",
         }) {
        if (name == reserved) {
            return true;
        }
    }
    return false;
}

auto append_selected_environment(glove::container::profile& profile, const options& opts)
    -> std::expected<void, std::string> {
    std::string extra_prefix;
    for (const auto& dir : opts.extra_path_dirs) {
        if (!dir.empty()) {
            extra_prefix += dir + ":";
        }
    }
    profile.environment = {
        "PATH=" + extra_prefix + "/usr/bin:/bin:/usr/sbin:/sbin", "TERM=xterm-256color"
    };
    bool explicit_path = false;
    for (const auto& name : opts.environment_names) {
        if (name.empty() || name.find('=') != std::string::npos) {
            return std::unexpected(std::string{"--env requires a variable name, not NAME=VALUE"});
        }
        if (reserved_environment_name(name)) {
            return std::unexpected(
                std::string{"--env cannot override glove-managed variable "} + name
            );
        }
        const char* value = std::getenv(name.c_str());
        if (value == nullptr) {
            return std::unexpected(std::string{"selected environment variable is unset: "} + name);
        }
        if (name == "PATH") {
            if (explicit_path) {
                return std::unexpected(std::string{"duplicate environment entry: 'PATH'"});
            }
            explicit_path = true;
            profile.environment[0] = "PATH=" + extra_prefix + value;
            continue;
        }
        profile.environment.push_back(name + "=" + value);
    }
    for (const auto& [name, value] : opts.environment_values) {
        if (name.empty() || name.find('=') != std::string::npos ||
            value.find('\0') != std::string::npos) {
            return std::unexpected("invalid profile environment entry '" + name + "'");
        }
        if (reserved_environment_name(name)) {
            return std::unexpected("a profile cannot set glove-managed variable " + name);
        }
        if (name == "PATH") {
            if (explicit_path) {
                return std::unexpected(std::string{"duplicate environment entry: 'PATH'"});
            }
            explicit_path = true;
            profile.environment[0] = "PATH=" + extra_prefix + value;
            continue;
        }
        profile.environment.push_back(name + "=" + value);
    }
    return {};
}

auto build_profile(const options& opts, const std::filesystem::path& runtime_root)
    -> std::expected<glove::container::profile, std::string> {
    glove::container::profile profile;
    profile.allow_loopback_listen = opts.allow_loopback_listen;
    profile.system_services = opts.system_services;
    profile.service_ports = opts.service_ports;
    profile.listen_ports = opts.listen_ports;
    for (const auto& endpoint : opts.unix_socket_endpoints) {
        auto resolved = resolve_absolute(endpoint);
        if (!resolved) {
            return std::unexpected(resolved.error());
        }
        profile.unix_socket_endpoints.push_back(std::move(*resolved));
    }
    if (auto environment = append_selected_environment(profile, opts); !environment) {
        return std::unexpected(environment.error());
    }

    profile.filesystem.push_back({.path = runtime_root.string(), .writable = true});
    profile.home_dir = (runtime_root / "home").string();
    profile.temp_dir = (runtime_root / "tmp").string();
    profile.work_dir = runtime_root.string();

    if (opts.workspace) {
        auto workspace = resolve_absolute(*opts.workspace);
        if (!workspace) {
            return std::unexpected(workspace.error());
        }
        profile.filesystem.push_back({.path = *workspace, .writable = true});
        profile.work_dir = *workspace;
    }

    for (const auto& path : opts.readable) {
        auto resolved = resolve_absolute(path);
        if (!resolved) {
            return std::unexpected(resolved.error());
        }
        profile.filesystem.push_back({.path = std::move(*resolved), .writable = false});
    }
    for (const auto& path : opts.writable) {
        auto resolved = resolve_absolute(path);
        if (!resolved) {
            return std::unexpected(resolved.error());
        }
        profile.filesystem.push_back({.path = std::move(*resolved), .writable = true});
    }
    return profile;
}

auto provision(const glove::container::profile& profile) -> std::expected<void, std::string> {
    for (const auto& path : {profile.home_dir, profile.temp_dir}) {
        if (!path) {
            continue;
        }
        std::error_code ec;
        std::filesystem::create_directories(*path, ec);
        if (ec) {
            return std::unexpected(
                std::string{"cannot create private sandbox directory '"} + *path +
                "': " + ec.message()
            );
        }
        std::filesystem::permissions(
            *path, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace, ec
        );
        if (ec) {
            return std::unexpected(
                std::string{"cannot protect private sandbox directory '"} + *path +
                "': " + ec.message()
            );
        }
    }
    for (const auto& rule : profile.filesystem) {
        std::error_code ec;
        if (!std::filesystem::exists(rule.path, ec) || ec) {
            return std::unexpected(
                std::string{"explicit filesystem path does not exist: '"} + rule.path + "'"
            );
        }
    }
    return {};
}

auto path_within(const std::filesystem::path& candidate, const std::filesystem::path& root)
    -> bool {
    const auto nc = candidate.lexically_normal();
    const auto nr = root.lexically_normal();
    const auto [mr, mc] = std::ranges::mismatch(nr, nc);
    return mr == nr.end();
}

auto canonicalize_for_compare(const std::filesystem::path& path)
    -> std::optional<std::filesystem::path> {
    std::error_code ec;
    auto current = path.lexically_normal();
    for (int hop = 0; hop < 8; ++hop) {
        if (!std::filesystem::is_symlink(current, ec) || ec) {
            break;
        }
        auto target = std::filesystem::read_symlink(current, ec);
        if (ec) {
            break;
        }
        current =
            (target.is_relative() ? current.parent_path() / target : target).lexically_normal();
    }
    auto resolved = std::filesystem::weakly_canonical(current, ec);
    if (ec || resolved.empty()) {
        return std::nullopt;
    }
    return resolved;
}

auto check_unix_socket_endpoints(
    const std::vector<std::string>& endpoints, const std::filesystem::path& runtime_root
) -> std::expected<void, std::string> {
    if (endpoints.empty()) {
        return {};
    }
    std::optional<std::filesystem::path> herdr_canon;
    if (const char* herdr_sock = std::getenv("HERDR_SOCKET_PATH");
        herdr_sock != nullptr && *herdr_sock != '\0') {
        herdr_canon = canonicalize_for_compare(std::filesystem::path{herdr_sock});
    }
    std::vector<std::pair<std::string, std::filesystem::path>> forbidden_roots;
    if (auto rt_canon = canonicalize_for_compare(runtime_root)) {
        forbidden_roots.emplace_back("sandbox runtime directory", std::move(*rt_canon));
    }
    const auto home = invoking_user_home();
    if (!home.empty()) {
        for (const char* sensitive : {".ssh", ".gnupg", ".aws"}) {
            if (auto sens_canon = canonicalize_for_compare(home / sensitive)) {
                forbidden_roots.emplace_back(
                    std::string{"sensitive directory "} + sensitive, std::move(*sens_canon)
                );
            }
        }
    }
    for (const auto& raw : endpoints) {
        const auto ep = canonicalize_for_compare(std::filesystem::path{raw});
        if (!ep) {
            return std::unexpected(std::string{"cannot canonicalize Unix socket endpoint: "} + raw);
        }
        if (herdr_canon && *ep == *herdr_canon) {
            return std::unexpected(
                std::string{"Unix socket endpoint cannot expose HERDR_SOCKET_PATH"}
            );
        }
        for (const auto& [label, root] : forbidden_roots) {
            if (path_within(*ep, root)) {
                return std::unexpected(
                    std::string{"Unix socket endpoint cannot target "} + label + ": '" + raw + "'"
                );
            }
        }
    }
    return {};
}

// Read a host Pi configuration file under the staging rules: owned by the
// effective user, a regular file of at most 4 MiB, and, when it is a symlink and
// `allow_owner_symlink` is set, resolving to a same-named owned file inside an
// approved tree. Absent is `std::nullopt`; present but refused is an error, so a
// caller can fail closed instead of treating the file as empty.
auto read_host_owned_config(const std::filesystem::path& src, bool allow_owner_symlink)
    -> std::expected<std::optional<std::string>, std::string> {
    const auto refused = [&](std::string_view why) {
        return std::unexpected(src.filename().string() + " " + std::string{why});
    };
    struct ::stat link_st{};
    if (::lstat(src.c_str(), &link_st) != 0) {
        if (errno == ENOENT) {
            return std::optional<std::string>{};
        }
        return refused("cannot be inspected");
    }
    if (link_st.st_uid != ::geteuid()) {
        return refused("is not owned by the current user");
    }
    std::filesystem::path open_path = src;
    struct ::stat expected_st = link_st;
    if (S_ISLNK(link_st.st_mode)) {
        if (!allow_owner_symlink) {
            return refused("is a symlink");
        }
        std::error_code ec;
        const auto target = std::filesystem::canonical(src, ec);
        if (ec || target.empty()) {
            return refused("is not a readable owned regular file in an approved location");
        }
        // Validate target constraints:
        // 1. Target filename must match src filename (prevent settings.json -> id_rsa/auth.json)
        if (target.filename() != src.filename()) {
            return refused("is not a readable owned regular file in an approved location");
        }
        // 2. Target must be a regular file owned by the user
        struct ::stat target_st{};
        if (::stat(target.c_str(), &target_st) != 0 || target_st.st_uid != ::geteuid() ||
            !S_ISREG(target_st.st_mode)) {
            return refused("is not a readable owned regular file in an approved location");
        }
        // 3. Target must not contain sensitive path components
        const std::string target_str = target.string();
        for (std::string_view sensitive :
             {".ssh",
              ".gnupg",
              ".aws",
              ".azure",
              ".kube",
              "auth.json",
              "id_rsa",
              "id_ed25519",
              "token"}) {
            if (target_str.find(sensitive) != std::string::npos) {
                return refused("is not a readable owned regular file in an approved location");
            }
        }
        // 4. Target must be within approved trees
        const char* home = std::getenv("HOME");
        if (home != nullptr && *home != '\0') {
            const std::filesystem::path home_path{home};
            std::error_code home_ec;
            const auto canon_home = std::filesystem::canonical(home_path, home_ec);
            if (home_ec || canon_home.empty()) {
                return refused("is not a readable owned regular file in an approved location");
            }
            const bool in_approved =
                path_within(target, canon_home / ".pi") ||
                path_within(target, canon_home / "Documents" / "depend" / "dotfiles") ||
                path_within(target, canon_home / ".dotfiles") ||
                path_within(target, src.parent_path());
            if (!in_approved) {
                return refused("is not a readable owned regular file in an approved location");
            }
        }
        open_path = target;
        expected_st = target_st;
    }
    // O_NONBLOCK: a FIFO planted in place of a config file must not hang the
    // launch before the regular-file check below rejects it.
    const int in_fd = ::open(open_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (in_fd < 0) {
        return refused("is not a readable owned regular file in an approved location");
    }
    struct ::stat before{};
    constexpr std::uint64_t kMaxGuestConfigBytes = 4U * 1024U * 1024U;
    if (::fstat(in_fd, &before) != 0 || !S_ISREG(before.st_mode) || before.st_uid != ::geteuid() ||
        before.st_dev != expected_st.st_dev || before.st_ino != expected_st.st_ino ||
        before.st_size < 0 || static_cast<std::uint64_t>(before.st_size) > kMaxGuestConfigBytes) {
        (void)::close(in_fd);
        return refused("is not a readable owned regular file in an approved location");
    }
    std::string contents(static_cast<std::size_t>(before.st_size), '\0');
    std::size_t offset = 0;
    while (offset < contents.size()) {
        const ::ssize_t n = ::read(in_fd, contents.data() + offset, contents.size() - offset);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            (void)::close(in_fd);
            return refused("could not be read");
        }
        offset += static_cast<std::size_t>(n);
    }
    struct ::stat after{};
    if (::fstat(in_fd, &after) != 0 || after.st_dev != before.st_dev ||
        after.st_ino != before.st_ino || after.st_size != before.st_size ||
        after.st_mtime != before.st_mtime) {
        (void)::close(in_fd);
        return refused("is not a readable owned regular file in an approved location");
    }
    (void)::close(in_fd);
    return std::optional<std::string>{std::move(contents)};
}

void copy_regular_file_0600(
    const std::filesystem::path& src,
    const std::filesystem::path& dst,
    bool allow_owner_symlink = false
) noexcept {
    auto read = read_host_owned_config(src, allow_owner_symlink);
    if (!read || !*read) {
        return;
    }
    const std::string contents = std::move(**read);

    const int out_fd =
        ::open(dst.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out_fd < 0) {
        return;
    }
    std::size_t written = 0;
    while (written < contents.size()) {
        const ::ssize_t n = ::write(out_fd, contents.data() + written, contents.size() - written);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            (void)::close(out_fd);
            (void)::unlink(dst.c_str());
            return;
        }
        written += static_cast<std::size_t>(n);
    }
    (void)::fchmod(out_fd, 0600);
    (void)::close(out_fd);
}

auto detect_loopback_port_in_models_json(const std::filesystem::path& models_json_path)
    -> std::optional<std::uint16_t> {
    std::ifstream in(models_json_path, std::ios::binary);
    if (!in) {
        return std::nullopt;
    }
    std::string content((std::istreambuf_iterator<char>(in)), {});
    for (std::string_view prefix :
         {std::string_view{"http://127.0.0.1:"}, std::string_view{"http://localhost:"}}) {
        const auto pos = content.find(prefix);
        if (pos == std::string::npos) {
            continue;
        }
        std::size_t idx = pos + prefix.size();
        unsigned port = 0;
        std::size_t digits = 0;
        while (idx < content.size() && content[idx] >= '0' && content[idx] <= '9' && digits < 6) {
            port = port * 10U + static_cast<unsigned>(content[idx] - '0');
            ++idx;
            ++digits;
        }
        if (digits > 0 && port >= 1U && port <= 65535U) {
            return static_cast<std::uint16_t>(port);
        }
    }
    return std::nullopt;
}

auto read_small_file(const std::filesystem::path& path) -> std::optional<std::string> {
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return std::nullopt;
    }
    constexpr std::size_t limit = 4U * 1024U * 1024U;
    std::string text;
    std::array<char, 8192> chunk{};
    while (text.size() <= limit) {
        const ::ssize_t n = ::read(fd, chunk.data(), chunk.size());
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        text.append(chunk.data(), static_cast<std::size_t>(n));
    }
    (void)::close(fd);
    if (text.size() > limit) {
        return std::nullopt;
    }
    return text;
}

// Replace a staged guest file through a same-directory temporary so a failed
// write leaves the previous copy, never a truncated one.
auto replace_file_0600(const std::filesystem::path& path, std::string_view text) -> bool {
    const auto tmp = path.string() + ".tmp." + std::to_string(::getpid());
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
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
        return false;
    }
    return true;
}

// Point local Pi packages at absolute paths the sandbox can read, and drop the
// ones it cannot so Pi starts instead of aborting on an unreadable manifest.
// Relative sources resolve from the host agent directory, as Pi resolves them.
void stage_guest_pi_settings(
    const std::filesystem::path& host_home,
    const std::filesystem::path& host_pi_dir,
    const std::filesystem::path& guest_pi_dir,
    const glove::container::profile& profile,
    bool report
) {
    const auto guest_settings = guest_pi_dir / "settings.json";
    if (!std::filesystem::exists(std::filesystem::symlink_status(guest_settings))) {
        return;
    }
    const auto text = read_small_file(guest_settings);
    if (!text) {
        (void)::unlink(guest_settings.c_str());
        return;
    }
    auto packages = glove::run::pi_local_package_sources(*text, host_pi_dir, host_home);
    if (!packages) {
        // Keep the copy as staged: losing defaultProvider/defaultModel is worse
        // than a local package path that may not resolve in the sandbox.
        std::fprintf(
            stderr,
            "glove: Pi settings.json staged unchanged; local package paths not rewritten: %s\n",
            packages.error().c_str()
        );
        return;
    }
    std::map<std::string, std::string> exposed;
    for (const auto& package : *packages) {
        // Entries under the agent directory keep their original form: the
        // guest mirrors npm, skills, pi-subagents, pi-web-access, and missions
        // there, and anything else under it was not loadable before either.
        if (path_within(package.resolved, host_pi_dir)) {
            const std::string_view declared{package.declared};
            exposed.emplace(
                package.declared,
                std::string{declared.starts_with('+') ? declared.substr(1) : declared}
            );
            continue;
        }
        auto canonical = glove::run::pi_package_exposure(package.resolved, host_home, host_pi_dir);
        const auto covers = [&](const auto& rule) {
            return path_within(*canonical, std::filesystem::path{rule.path});
        };
        if (canonical && std::ranges::any_of(profile.filesystem, covers)) {
            exposed.emplace(package.declared, canonical->string());
            continue;
        }
        if (!report) {
            continue;
        }
        std::string reason = canonical ? "path is not exposed" : canonical.error();
        if (canonical && std::ranges::any_of(profile.filesystem, [&](const auto& rule) {
                return path_within(std::filesystem::path{rule.path}, *canonical);
            })) {
            reason = "it contains the workspace or another mounted path; use a workspace "
                     "outside it";
        }
        std::fprintf(
            stderr,
            "glove: Pi resource '%s' is not loaded in the sandbox (%s)\n",
            glove::run::printable(package.declared).c_str(),
            glove::run::printable(reason).c_str()
        );
    }
    auto rewritten = glove::run::rewrite_pi_settings_packages(*text, exposed);
    if (!rewritten || !replace_file_0600(guest_settings, *rewritten)) {
        std::fprintf(stderr, "glove: Pi settings.json not staged: cannot rewrite packages\n");
        (void)::unlink(guest_settings.c_str());
    }
}

// Remove credentials from the staged models.json; on any failure the guest
// gets no models.json rather than an unscrubbed one.
void stage_guest_pi_models(const std::filesystem::path& guest_pi_dir) {
    const auto guest_models = guest_pi_dir / "models.json";
    if (!std::filesystem::exists(std::filesystem::symlink_status(guest_models))) {
        return;
    }
    const auto text = read_small_file(guest_models);
    auto scrubbed = text ? glove::run::scrub_pi_models_credentials(*text)
                         : std::expected<std::string, std::string>{std::unexpected("unreadable")};
    if (!scrubbed || !replace_file_0600(guest_models, *scrubbed)) {
        std::fprintf(stderr, "glove: Pi models.json not staged: cannot remove credentials\n");
        (void)::unlink(guest_models.c_str());
    }
}

void provision_guest_agent_home(const options& opts, glove::container::profile& profile) noexcept {
    if (!opts.seed_guest_agent_home || !profile.home_dir) {
        return;
    }
    if (opts.egress.empty()) {
        profile.environment.push_back("PI_OFFLINE=1");
        profile.environment.push_back("NPM_CONFIG_OFFLINE=true");
    }
    profile.environment.push_back("NPM_CONFIG_UPDATE_NOTIFIER=false");

    const char* host_home_env = std::getenv("HOME");
    if (host_home_env == nullptr || *host_home_env == '\0') {
        return;
    }
    std::error_code ec;
    const std::filesystem::path host_home{host_home_env};
    const std::filesystem::path guest_home{*profile.home_dir};

    const auto host_pi_dir = host_home / ".pi" / "agent";
    if (std::filesystem::is_directory(host_pi_dir, ec) && !ec) {
        const auto guest_pi_dir = guest_home / ".pi" / "agent";
        std::filesystem::create_directories(guest_pi_dir / "sessions", ec);
        std::filesystem::permissions(
            guest_pi_dir,
            std::filesystem::perms::owner_all,
            std::filesystem::perm_options::replace,
            ec
        );
        // Copy non-credential configuration files (allowing owner-owned dotfile
        // symlinks for settings.json/models.json/pi-recurse.json). Raw host
        // credential files (`auth.json`) are never copied; write an empty `{}`
        // `auth.json` matching the native Pi adapter contract.
        for (const char* name : {
                 "settings.json",
                 "models.json",
                 "models-store.json",
                 "mcp-onboarding.json",
                 "mcp-last-seen-version.json",
                 "trust.json",
                 "pi-recurse.json",
             }) {
            copy_regular_file_0600(host_pi_dir / name, guest_pi_dir / name, true);
        }
        stage_guest_pi_settings(
            host_home, host_pi_dir, guest_pi_dir, profile, opts.report_pi_packages
        );
        stage_guest_pi_models(guest_pi_dir);
        // Strictly preserve credential boundary: guest auth.json is ALWAYS empty `{}`.
        const auto guest_auth = guest_pi_dir / "auth.json";
        const int auth_fd =
            ::open(guest_auth.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (auth_fd >= 0) {
            (void)::write(auth_fd, "{}\n", 3);
            (void)::fchmod(auth_fd, 0600);
            (void)::close(auth_fd);
        }
        // Symlink read-only installed package/skill directories into the guest
        // PI_CODING_AGENT_DIR so Pi finds `lsp-pi` and installed extensions
        // locally without invoking `npm install` against registry.npmjs.org.
        for (const char* dir_name :
             {"npm", "skills", "pi-subagents", "pi-web-access", "missions"}) {
            const auto src_dir = host_pi_dir / dir_name;
            const auto dst_link = guest_pi_dir / dir_name;
            struct ::stat st{};
            if (::lstat(src_dir.c_str(), &st) != 0 || st.st_uid != ::geteuid()) {
                continue;
            }
            std::error_code canon_ec;
            const auto canon = std::filesystem::canonical(src_dir, canon_ec);
            if (canon_ec || canon.empty()) {
                continue;
            }
            struct ::stat cst{};
            if (::stat(canon.c_str(), &cst) != 0 || !S_ISDIR(cst.st_mode) ||
                cst.st_uid != ::geteuid()) {
                continue;
            }
            const std::string canon_str = canon.string();
            if (canon_str.find(".ssh") != std::string::npos ||
                canon_str.find("auth.json") != std::string::npos) {
                continue;
            }
            const bool in_approved =
                path_within(canon, host_pi_dir) ||
                path_within(canon, host_home / "Documents" / "depend" / "dotfiles") ||
                path_within(canon, host_home / ".dotfiles");
            if (!in_approved) {
                continue;
            }
            if (!std::filesystem::exists(dst_link, ec)) {
                std::filesystem::create_directory_symlink(canon, dst_link, ec);
            }
        }
        profile.environment.push_back("PI_CODING_AGENT_DIR=" + guest_pi_dir.string());
    }

    // Symlink read-only Sage config, skill libraries, and rustup toolchains
    // into the guest HOME so agent plugins and Rust tools (`cargo`/`rustc`) work offline.
    for (const auto& rel : {
             std::filesystem::path{".config"} / "sage",
             std::filesystem::path{".local"} / "share" / "sage",
             std::filesystem::path{".rustup"},
         }) {
        const auto src_dir = host_home / rel;
        const auto dst_link = guest_home / rel;
        struct ::stat st{};
        if (::lstat(src_dir.c_str(), &st) != 0 || st.st_uid != ::geteuid()) {
            continue;
        }
        std::error_code canon_ec;
        const auto canon = std::filesystem::canonical(src_dir, canon_ec);
        if (canon_ec || canon.empty()) {
            continue;
        }
        struct ::stat cst{};
        if (::stat(canon.c_str(), &cst) != 0 || !S_ISDIR(cst.st_mode) ||
            cst.st_uid != ::geteuid()) {
            continue;
        }
        const std::string canon_str = canon.string();
        if (canon_str.find(".ssh") != std::string::npos ||
            canon_str.find(".gnupg") != std::string::npos) {
            continue;
        }
        const bool in_approved =
            path_within(canon, host_home / rel) ||
            path_within(canon, host_home / "Documents" / "depend" / "dotfiles") ||
            path_within(canon, host_home / ".dotfiles");
        if (!in_approved) {
            continue;
        }
        if (!std::filesystem::exists(dst_link, ec)) {
            std::filesystem::create_directories(dst_link.parent_path(), ec);
            std::filesystem::create_directory_symlink(canon, dst_link, ec);
        }
    }
    if (const auto rustup_dir = host_home / ".rustup";
        std::filesystem::is_directory(rustup_dir, ec) && !ec) {
        profile.environment.push_back("RUSTUP_HOME=" + rustup_dir.string());
    }

    const auto host_agy_dir = host_home / ".gemini" / "antigravity-cli";
    if (std::filesystem::is_directory(host_agy_dir, ec) && !ec) {
        const auto guest_agy_dir = guest_home / ".gemini" / "antigravity-cli";
        std::filesystem::create_directories(guest_agy_dir, ec);
        for (const char* name : {"settings.json", "installation_id"}) {
            copy_regular_file_0600(host_agy_dir / name, guest_agy_dir / name, false);
        }
    }
}

auto prepare_profile(const options& opts, const std::filesystem::path& runtime_root)
    -> std::expected<glove::container::profile, std::string> {
    auto raw = build_profile(opts, runtime_root);
    if (!raw) {
        return std::unexpected(raw.error());
    }
    auto validated = glove::container::validate(*raw);
    if (!validated) {
        return std::unexpected(std::string{"profile: "} + validated.error());
    }
    // Glove's own configuration and state stay host-only, whatever the
    // operator granted: an agent that could write a launch profile would
    // choose its next sandbox.
    if (auto refused = refuse_glove_root_exposure(
            glove::container::exposed_grant_paths(*validated), protected_glove_roots()
        );
        !refused) {
        return std::unexpected(refused.error());
    }
    if (auto refused =
            refuse_glove_root_exposure(validated->unix_socket_endpoints, protected_glove_roots());
        !refused) {
        return std::unexpected(refused.error());
    }
    if (auto sock_ok = check_unix_socket_endpoints(validated->unix_socket_endpoints, runtime_root);
        !sock_ok) {
        return std::unexpected(sock_ok.error());
    }
    if (auto prepared = provision(*validated); !prepared) {
        return std::unexpected(prepared.error());
    }
    provision_guest_agent_home(opts, *validated);
    auto revalidated = glove::container::validate(*validated);
    if (!revalidated) {
        return std::unexpected(
            std::string{"profile changed during provisioning: "} + revalidated.error()
        );
    }
    if (auto refused = refuse_glove_root_exposure(
            glove::container::exposed_grant_paths(*revalidated), protected_glove_roots()
        );
        !refused) {
        return std::unexpected(refused.error());
    }
    return revalidated;
}

auto validate_audit_parent_chain(const std::filesystem::path& dir)
    -> std::expected<int, std::string> {
    if (!dir.is_absolute()) {
        return std::unexpected("audit parent directory must be absolute: " + dir.string());
    }
    const auto norm = dir.lexically_normal();
    int current_fd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (current_fd < 0) {
        return std::unexpected(std::string{"cannot open root directory: "} + std::strerror(errno));
    }
    for (const auto& part : norm) {
        const std::string name = part.string();
        if (name.empty() || name == "/") {
            continue;
        }
        int next_fd =
            ::openat(current_fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0 && errno == ENOENT) {
            if (::mkdirat(current_fd, name.c_str(), 0700) != 0 && errno != EEXIST) {
                const int err = errno;
                (void)::close(current_fd);
                return std::unexpected(
                    "cannot create audit directory component '" + name + "': " + std::strerror(err)
                );
            }
            next_fd =
                ::openat(current_fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (next_fd < 0) {
            const int err = errno;
            (void)::close(current_fd);
            return std::unexpected(
                "cannot open audit directory component '" + name + "': " + std::strerror(err)
            );
        }
        (void)::close(current_fd);
        current_fd = next_fd;

        struct ::stat st{};
        if (::fstat(current_fd, &st) != 0) {
            const int err = errno;
            (void)::close(current_fd);
            return std::unexpected(
                "cannot stat audit directory component '" + name + "': " + std::strerror(err)
            );
        }
        if (!S_ISDIR(st.st_mode)) {
            (void)::close(current_fd);
            return std::unexpected("audit directory component is not a directory: '" + name + "'");
        }
        // Reject group/world-writable directories unless sticky bit is set (e.g. /tmp).
        if ((st.st_mode & 0022) != 0 && !(st.st_mode & S_ISVTX)) {
            (void)::close(current_fd);
            return std::unexpected(
                "audit directory component has unsafe permissions (group/world writable): '" +
                name + "'"
            );
        }
        // Verify ownership: root or current user.
        if (st.st_uid != ::geteuid() && st.st_uid != 0) {
            (void)::close(current_fd);
            return std::unexpected(
                "audit directory component not owned by current user or root: '" + name + "'"
            );
        }
        // Tighten permissions on user-owned components:
        if (st.st_uid == ::geteuid()) {
            if (::fchmod(current_fd, 0700) != 0) {
                const int err = errno;
                (void)::close(current_fd);
                return std::unexpected(
                    "cannot tighten permissions on audit directory component '" + name +
                    "': " + std::strerror(err)
                );
            }
        }
    }
    return current_fd;
}

auto audit_destination(
    const std::optional<std::filesystem::path>& requested, const glove::container::profile& profile
) -> std::expected<std::optional<std::filesystem::path>, std::string> {
    if (requested) {
        auto absolute = resolve_absolute(*requested);
        if (!absolute) {
            return std::unexpected(absolute.error());
        }
        std::error_code ec;
        auto destination = std::filesystem::weakly_canonical(*absolute, ec);
        if (ec) {
            return std::unexpected(
                std::string{"cannot resolve audit destination: "} + ec.message()
            );
        }
        for (const auto& rule : profile.filesystem) {
            if (path_within(destination, std::filesystem::path{rule.path})) {
                return std::unexpected(
                    std::string{"audit destination must be outside every agent-visible path: '"} +
                    destination.string() + "'"
                );
            }
        }
        return std::optional<std::filesystem::path>{std::move(destination)};
    }

    // Default to a host state log file (`<XDG_STATE_HOME>/glove/logs/session.jsonl`)
    // when outside every agent-visible path so launch/egress/MCP audit events are
    // persisted without writing to the interactive terminal.
    std::optional<std::filesystem::path> state_base;
    if (const char* xdg_state = std::getenv("XDG_STATE_HOME");
        xdg_state != nullptr && *xdg_state == '/') {
        state_base = std::filesystem::path{xdg_state} / "glove" / "logs";
    } else if (const char* home = std::getenv("HOME"); home != nullptr && *home == '/') {
        state_base = std::filesystem::path{home} / ".local" / "state" / "glove" / "logs";
    }
    if (state_base) {
        auto valid_chain = validate_audit_parent_chain(*state_base);
        if (!valid_chain) {
            return std::unexpected("insecure default audit directory: " + valid_chain.error());
        }
        (void)::close(*valid_chain);
        std::error_code ec;
        std::filesystem::permissions(
            *state_base,
            std::filesystem::perms::owner_all,
            std::filesystem::perm_options::replace,
            ec
        );
        if (ec) {
            return std::unexpected(
                "cannot set 0700 permissions on audit directory: " + ec.message()
            );
        }
        const auto default_log = *state_base / "session.jsonl";
        for (const auto& rule : profile.filesystem) {
            if (path_within(default_log, std::filesystem::path{rule.path}) ||
                path_within(*state_base, std::filesystem::path{rule.path})) {
                return std::unexpected(
                    std::string{"default audit log is exposed to agent filesystem mount: '"} +
                    rule.path + "'"
                );
            }
        }
        return std::optional<std::filesystem::path>{default_log};
    }
    return std::optional<std::filesystem::path>{};
}

#if defined(GLOVE_HAS_REFLECTION)
struct[[= glove::reflect::tool_meta{
    "sandbox_info", "Inspect active Glove sandbox boundaries and mediated upstreams"
}]] sandbox_info_args {
    [[= glove::reflect::param_meta{
        "detail", "Include upstream count in response", false
    }]] std::optional<bool>
        detail;
};
#endif

auto build_registry(
    const std::vector<upstream_spec>& upstreams,
    [[maybe_unused]] std::span<const std::uint16_t> service_ports
) -> std::expected<std::unique_ptr<glove::kernel::registry>, std::string> {
    auto registry = std::make_unique<glove::kernel::registry>();
    auto reflected = std::make_unique<glove::reflect::reflected_extension>("glove");
    const std::size_t upstream_count = upstreams.size();
#if defined(GLOVE_HAS_REFLECTION)
    if (auto added = reflected->add_tool<sandbox_info_args>(
            [upstream_count](const sandbox_info_args&)
                -> std::expected<glove::mcp::tool_call_result, std::string> {
                return glove::mcp::tool_call_result{
                    .status = glove::mcp::tool_call_status::ok,
                    .content = "glove_sandboxed=true upstreams=" + std::to_string(upstream_count),
                    .structured_json = {},
                    .error_message = {},
                };
            }
        );
        !added) {
        return std::unexpected(added.error());
    }
#else
    if (auto added = reflected->add_descriptor_tool(
            glove::mcp::tool_descriptor{
                .name = "sandbox_info",
                .description = "Inspect active Glove sandbox boundaries and mediated upstreams",
                .input_schema_json = R"({"type":"object","properties":{},"required":[]})",
                .annotations = {},
            },
            [upstream_count](std::string_view)
                -> std::expected<glove::mcp::tool_call_result, std::string> {
                return glove::mcp::tool_call_result{
                    .status = glove::mcp::tool_call_status::ok,
                    .content = "glove_sandboxed=true upstreams=" + std::to_string(upstream_count),
                    .structured_json = {},
                    .error_message = {},
                };
            }
        );
        !added) {
        return std::unexpected(added.error());
    }
#endif
    if (auto added = registry->add(std::move(reflected)); !added) {
        return std::unexpected(added.error());
    }
    for (const auto& upstream : upstreams) {
        if (upstream.argv.empty()) {
            return std::unexpected(std::string{"upstream '"} + upstream.name + "': empty argv");
        }
        glove::mcp::stdio_child_options child{
            .program = upstream.argv.front(),
            .args = upstream.argv,
            .environment = {},
#if defined(__linux__)
            .sandbox = {
                .enabled = true,
                .allow_network = false,
                .service_ports = {service_ports.begin(), service_ports.end()}
            },
#endif
        };
        auto transport = glove::mcp::make_stdio_transport(child);
        if (!transport) {
            return std::unexpected(
                std::string{"upstream '"} + upstream.name + "': " + transport.error()
            );
        }
        auto client = glove::mcp::make_client(std::move(*transport));
        auto lazy = glove::mcp::make_lazy_init_client(
            std::move(client), "glove", std::string{glove::version}
        );
        auto extension = glove::kernel::make_mcp_extension(upstream.name, std::move(lazy));
        if (auto added = registry->add(std::move(extension)); !added) {
            return std::unexpected(added.error());
        }
    }
    return registry;
}

auto build_audit_sink(const std::optional<std::filesystem::path>& path, bool is_default_log)
    -> std::expected<std::shared_ptr<glove::audit::sink>, std::string> {
    if (path) {
        glove::audit::jsonl_sink_limits limits{};
        if (is_default_log) {
            limits.max_file_bytes = 10U * 1024U * 1024U;
        }
        if (is_default_log) {
            // Concurrent launches each need a journal; only an explicit
            // --audit-log that is in use stays an error.
            auto journal = detail::open_default_audit_journal(*path, limits);
            if (!journal) {
                return std::unexpected(
                    "failed to open audit journal '" + path->string() + "': " + journal.error()
                );
            }
            if (journal->overflow) {
                const std::string line = std::string{detail::own_audit_journal_notice_prefix} +
                                         journal->path.string() + "\n";
                static_cast<void>(std::fputs(line.c_str(), stderr));
            }
            return std::move(journal->sink);
        }
        auto file_sink = glove::audit::make_jsonl_sink(*path, limits);
        if (!file_sink) {
            return std::unexpected(
                "failed to open audit journal '" + path->string() + "': " + file_sink.error()
            );
        }
        return *file_sink;
    }
    return glove::audit::make_memory_sink();
}

auto record(
    const std::shared_ptr<glove::audit::sink>& sink,
    glove::audit::action action,
    std::string subject,
    glove::mcp::tool_call_status status = glove::mcp::tool_call_status::ok,
    std::string error = {}
) -> std::expected<void, std::string> {
    if (!sink) {
        return {};
    }
    glove::audit::event event{
        .what = action,
        .tool_name = std::move(subject),
        .arguments_json = {},
        .status = status,
        .error_message = std::move(error),
    };
    return sink->record(event);
}

auto start_egress(
    const options& opts,
    glove::container::profile& profile,
    const std::shared_ptr<glove::audit::sink>& sink
) -> std::expected<std::unique_ptr<glove::net::egress_proxy>, std::string> {
    if (opts.egress.empty()) {
        return std::unique_ptr<glove::net::egress_proxy>{};
    }
    glove::net::egress_options proxy_options;
    proxy_options.allow = opts.egress;
    proxy_options.on_event =
        [sink](const glove::net::egress_event& event) -> std::expected<void, std::string> {
        const std::string target = event.host + ":" + std::to_string(event.port);
        const auto status = event.allowed ? glove::mcp::tool_call_status::ok
                                          : glove::mcp::tool_call_status::invalid_arguments;
        if (auto audited = record(sink, glove::audit::action::egress, target, status, event.detail);
            !audited) {
            return std::unexpected(audited.error());
        }
        return {};
    };
    auto proxy = glove::net::start_egress_proxy(std::move(proxy_options));
    if (!proxy) {
        return std::unexpected(std::string{"egress proxy: "} + proxy.error());
    }
    profile.proxy = glove::container::proxy_settings{
        .port = (*proxy)->port(),
        .url = (*proxy)->proxy_url(),
    };
    return std::move(*proxy);
}

// One built-in agent preset: the provider endpoint it talks to and the
// environment variable names that steer the client at the mediated proxy.
struct preset_definition {
    glove::net::endpoint_provider provider;
    std::string_view label;
    detail::provider_surface surface;
    std::string_view base_url_env;
    std::string_view api_key_env;
};

auto preset_definition_for(std::string_view name) -> std::optional<preset_definition> {
    if (name == "claude-code" || name == "claude") {
        return preset_definition{
            .provider = glove::net::endpoint_provider::anthropic,
            .label = "claude-code",
            .surface = detail::provider_surface::legacy_anthropic,
            .base_url_env = "ANTHROPIC_BASE_URL",
            .api_key_env = "ANTHROPIC_API_KEY",
        };
    }
    if (name == "codex" || name == "openai") {
        return preset_definition{
            .provider = glove::net::endpoint_provider::openai,
            .label = "codex",
            .surface = detail::provider_surface::legacy_openai,
            .base_url_env = "OPENAI_BASE_URL",
            .api_key_env = "OPENAI_API_KEY",
        };
    }
    if (name == "pi") {
        return preset_definition{
            .provider = glove::net::endpoint_provider::anthropic,
            .label = "pi",
            .surface = detail::provider_surface::legacy_anthropic,
            .base_url_env = "ANTHROPIC_BASE_URL",
            .api_key_env = "ANTHROPIC_API_KEY",
        };
    }
    return std::nullopt;
}

// An ephemeral, non-actionable session token. The agent presents it as its API
// key; only this session's host proxy accepts it, so a leaked environment or
// transcript exposes nothing usable off-host.
auto random_session_nonce() -> std::expected<std::string, std::string> {
    std::array<unsigned char, 24> bytes{};
    if (::getentropy(bytes.data(), bytes.size()) != 0) {
        return std::unexpected(std::string{"getentropy: "} + std::strerror(errno));
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string nonce = "glove-session-";
    for (const auto byte : bytes) {
        nonce.push_back(hex[byte >> 4U]);
        nonce.push_back(hex[byte & 0x0fU]);
    }
    return nonce;
}

struct preset_startup {
    std::unique_ptr<glove::net::credentialed_endpoint> endpoint;
    std::optional<glove::container::bridge_endpoint_settings> bridge;
    std::vector<std::string> environment;
    // Guest Pi models.json override: provider name, endpoint base URL, nonce.
    std::string pi_models_provider;
    std::string pi_base_url;
    std::string pi_nonce;
    // Guest OpenCode config override: provider name, key variable names,
    // endpoint base URL and session nonce.
    std::string opencode_provider;
    std::vector<std::string> opencode_key_env_vars;
    std::string opencode_base_url;
    std::string opencode_nonce;
};

// Pi's managed install keeps one provider catalog file per provider under the
// current release. A missing install or file yields an empty catalog, so a
// provider defined only in the host models.json can still be shared.
auto host_pi_provider_catalog(const std::filesystem::path& pi_agent_dir, std::string_view name)
    -> std::string {
    auto version = read_small_file(pi_agent_dir / "install" / "current-version");
    if (!version) {
        return {};
    }
    while (!version->empty() && (version->back() == '\n' || version->back() == '\r')) {
        version->pop_back();
    }
    const bool safe_version = !version->empty() && *version != "." && *version != ".." &&
                              std::ranges::all_of(*version, [](char c) {
                                  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                                         (c >= 'A' && c <= 'Z') || c == '.' || c == '_' ||
                                         c == '+' || c == '-';
                              });
    if (!safe_version) {
        return {};
    }
    const auto file = pi_agent_dir / "install" / "releases" / *version / "node_modules" /
                      "@earendil-works" / "pi-ai" / "dist" / "providers" / "data" /
                      (std::string{name} + ".json");
    return read_small_file(file).value_or(std::string{});
}

// Resolve the provider from host Pi data, read its secret on the host, and
// start one client-placed endpoint for it. The guest receives only the
// endpoint base URL and a session nonce (staged into its models.json later).
auto start_shared_pi_provider(
    const options& opts,
    const glove::container::profile& profile,
    const std::shared_ptr<glove::audit::sink>& sink
) -> std::expected<preset_startup, std::string> {
    const std::string name = opts.share_credential.value_or(std::string{});
    const char* home = std::getenv("HOME");
    if (home == nullptr || *home == '\0') {
        return std::unexpected(std::string{"--share-credential needs HOME to find host Pi data"});
    }
    if (!valid_pi_provider_name(name)) {
        return std::unexpected("invalid Pi provider name '" + printable(name) + "'");
    }
    const std::filesystem::path home_dir{home};
    std::error_code ec;
    const auto pi_root = std::filesystem::weakly_canonical(home_dir / ".pi", ec);
    if (ec) {
        return std::unexpected(std::string{"--share-credential cannot resolve ~/.pi"});
    }
    // Host Pi data decides where the key is sent. A session that can write it
    // could redirect the key in a later launch, so no writable mount may
    // overlap it.
    std::vector<std::string> writable = opts.writable;
    if (opts.workspace) {
        writable.push_back(opts.workspace->string());
    }
    std::vector<std::filesystem::path> guarded{pi_root};
    // A symlinked models.json is read from its target, so that folder decides
    // where a key goes as much as ~/.pi does.
    if (const auto target =
            std::filesystem::canonical(home_dir / ".pi" / "agent" / "models.json", ec);
        !ec && target.has_parent_path()) {
        guarded.push_back(target.parent_path());
    }
    ec.clear();
    const auto overlaps = [&](const std::filesystem::path& path) {
        for (const auto& root : guarded) {
#if defined(__APPLE__)
            // APFS is usually case-insensitive: ~/.PI names ~/.pi.
            const auto fold = [](const std::filesystem::path& value) {
                std::string text = value.lexically_normal().string();
                std::ranges::transform(text, text.begin(), [](char c) {
                    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
                });
                return std::filesystem::path{text};
            };
            if (path_within(fold(path), fold(root)) || path_within(fold(root), fold(path))) {
                return true;
            }
#else
            if (path_within(path, root) || path_within(root, path)) {
                return true;
            }
#endif
        }
        return false;
    };
    for (const auto& raw : writable) {
        const auto path = std::filesystem::weakly_canonical(std::filesystem::path{raw}, ec);
        if (ec || overlaps(path)) {
            return std::unexpected(
                "--share-credential refuses a writable workspace or --write path that overlaps "
                "~/.pi or the folder holding the host Pi models.json: " +
                printable(raw)
            );
        }
    }
    const auto pi_agent_dir = home_dir / ".pi" / "agent";
    auto models_read = read_host_owned_config(pi_agent_dir / "models.json", true);
    if (!models_read) {
        return std::unexpected("cannot use the host Pi " + models_read.error());
    }
    const std::string models = models_read->value_or(std::string{});
    const auto catalog = host_pi_provider_catalog(pi_agent_dir, name);
    auto provider = resolve_pi_shared_provider(name, catalog, models);
    if (!provider) {
        if (catalog.empty()) {
            return std::unexpected(
                provider.error() +
                " (Pi's catalog is read from its managed install under ~/.pi/agent/install; "
                "otherwise define the provider's baseUrl and api in ~/.pi/agent/models.json)"
            );
        }
        return std::unexpected(provider.error());
    }
    // A catalog provider redirected by models.json is sent only to a host the
    // operator names for this launch.
    const bool redirected =
        provider->origin_from_models_json && !provider->catalog_hosts.empty() &&
        std::ranges::find(provider->catalog_hosts, provider->host) == provider->catalog_hosts.end();
    if (opts.share_credential_origin && *opts.share_credential_origin != provider->host) {
        return std::unexpected(
            "--share-credential-origin " + printable(*opts.share_credential_origin) +
            " does not match the resolved host " + provider->host
        );
    }
    if (redirected && !opts.share_credential_origin) {
        return std::unexpected(
            "Pi provider '" + name + "' is redirected by ~/.pi/agent/models.json to " +
            provider->host + "; confirm with --share-credential-origin " + provider->host
        );
    }
    // A launch-profile secrets.provider names the key explicitly; it wins over
    // Pi's own sources and never falls back to them.
    std::expected<pi_shared_secret, std::string> secret = std::unexpected(std::string{});
    if (opts.provider_secret) {
        std::vector<std::string> exposed;
        for (const auto& rule : profile.filesystem) {
            exposed.push_back(rule.path);
        }
        auto resolved =
            detail::resolve_secret(*opts.provider_secret, invoking_user_home(), exposed);
        if (!resolved) {
            return std::unexpected(resolved.error());
        }
        secret = pi_shared_secret{
            .value = std::move(*resolved),
            .environment_variable = opts.provider_secret->source == secret_source::env
                                        ? std::optional<std::string>{opts.provider_secret->locator}
                                        : std::nullopt,
        };
    } else {
        auto auth_read = read_host_owned_config(pi_agent_dir / "auth.json", false);
        if (!auth_read) {
            return std::unexpected("cannot use the host Pi " + auth_read.error());
        }
        const std::string auth = auth_read->value_or(std::string{});
        secret = pi_shared_provider_secret(name, auth, models, [](std::string_view variable) {
            const std::string key{variable};
            const char* value = std::getenv(key.c_str());
            return value != nullptr && *value != '\0' ? std::optional<std::string>{value}
                                                      : std::nullopt;
        });
    }
    if (!secret) {
        return std::unexpected(secret.error());
    }
    // A forwarded variable would hand the sandbox the real secret beside the
    // mediated one: refuse the variable it came from and any equal value.
    for (const auto& forwarded : opts.environment_names) {
        const char* value = std::getenv(forwarded.c_str());
        if (forwarded == secret->environment_variable ||
            (value != nullptr && secret->value == value)) {
            return std::unexpected(
                "--share-credential cannot be combined with --env " + printable(forwarded) +
                ", which carries the shared secret"
            );
        }
    }
    for (const auto& entry : opts.environment_values) {
        if (entry.name == secret->environment_variable || entry.value == secret->value) {
            return std::unexpected(
                "--share-credential cannot be combined with environment value " +
                printable(entry.name) + ", which carries the shared secret"
            );
        }
    }
    std::fprintf(
        stderr,
        "glove: sharing the host credential for Pi provider '%s' with https://%s:%u%s only\n",
        name.c_str(),
        provider->host.c_str(),
        static_cast<unsigned>(provider->port),
        printable(provider->base_path).c_str()
    );
    auto nonce = random_session_nonce();
    if (!nonce) {
        return std::unexpected(nonce.error());
    }
    auto endpoint_options =
        detail::make_shared_provider_endpoint_options(*provider, std::move(secret->value), *nonce);
    if (!endpoint_options) {
        return std::unexpected(endpoint_options.error());
    }
    endpoint_options->on_event =
        [sink](const glove::net::endpoint_event& event) -> std::expected<void, std::string> {
        return detail::record_endpoint_event(sink, event);
    };
    endpoint_options->limits = {
        .max_requests = opts.max_model_requests,
        .max_requests_per_minute = opts.max_model_requests_per_minute,
        .max_tokens = opts.max_model_tokens,
    };
    auto endpoint = glove::net::start_credentialed_endpoint(std::move(*endpoint_options));
    if (!endpoint) {
        return std::unexpected(std::string{"credentialed endpoint: "} + endpoint.error());
    }
    auto base_url = (*endpoint)->base_url(glove::net::endpoint_provider::client_placed);
    if (!base_url) {
        return std::unexpected(base_url.error());
    }
    preset_startup startup;
    startup.bridge = glove::container::bridge_endpoint_settings{.port = (*endpoint)->port()};
    startup.pi_models_provider = provider->name;
    startup.pi_base_url = *base_url + provider->base_path;
    startup.pi_nonce = std::move(*nonce);
    startup.endpoint = std::move(*endpoint);
    // The endpoint owns the secret now. Children this process starts later
    // (the optional herdr reporter uses ::environ) must not inherit it.
    if (secret->environment_variable) {
        ::unsetenv(secret->environment_variable->c_str());
    }
    return startup;
}

auto overlaps_guarded_path(const std::filesystem::path& path, const std::filesystem::path& guarded)
    -> bool {
#if defined(__APPLE__)
    // APFS is usually case-insensitive: ~/.PI names ~/.pi.
    const auto fold = [](const std::filesystem::path& value) {
        std::string text = value.lexically_normal().string();
        std::ranges::transform(text, text.begin(), [](char c) {
            return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
        });
        return std::filesystem::path{text};
    };
    return path_within(fold(path), fold(guarded)) || path_within(fold(guarded), fold(path));
#else
    return path_within(path, guarded) || path_within(guarded, path);
#endif
}

// Resolve an OpenCode V2 provider from OpenCode's own catalog, host config and
// credential export, start one client-placed endpoint, and return the guest
// staging description. The real key never leaves the host.
auto start_shared_opencode_provider(
    const options& opts,
    const glove::container::profile&, // profile is validated after staging
    const std::shared_ptr<glove::audit::sink>& sink
) -> std::expected<preset_startup, std::string> {
    const std::string name = opts.share_credential.value_or(std::string{});
    const char* home = std::getenv("HOME");
    if (home == nullptr || *home == '\0') {
        return std::unexpected(
            std::string{"--share-credential needs HOME to find host OpenCode data"}
        );
    }
    if (!valid_pi_provider_name(name)) {
        return std::unexpected("invalid OpenCode provider name '" + printable(name) + "'");
    }
    auto paths = detail::resolve_opencode_host_paths(std::filesystem::path{home});
    if (!paths) {
        return std::unexpected(paths.error());
    }
    // Host OpenCode data decides which key is shared and where it is sent. A
    // sandbox that can write it could redirect a later launch, so no writable
    // mount may overlap it.
    std::vector<std::string> writable = opts.writable;
    if (opts.workspace) {
        writable.push_back(opts.workspace->string());
    }
    for (const auto& raw : writable) {
        std::error_code ec;
        const auto path = std::filesystem::weakly_canonical(std::filesystem::path{raw}, ec);
        if (ec) {
            return std::unexpected(
                std::string{"--share-credential cannot resolve a writable path: "} + printable(raw)
            );
        }
        for (const auto& guarded : paths->guarded_paths) {
            if (overlaps_guarded_path(path, guarded)) {
                return std::unexpected(
                    "--share-credential refuses a writable workspace or --write path that "
                    "overlaps host OpenCode data: " +
                    printable(raw)
                );
            }
        }
    }
    auto config = detail::read_opencode_host_config(*paths);
    if (!config) {
        return std::unexpected(config.error());
    }
    const std::string catalog = detail::read_opencode_host_catalog(*paths);
    auto provider = resolve_opencode_shared_provider(name, catalog, *config);
    if (!provider) {
        return std::unexpected(provider.error());
    }
    const bool redirected =
        provider->endpoint.origin_from_models_json && !provider->endpoint.catalog_hosts.empty() &&
        std::ranges::find(provider->endpoint.catalog_hosts, provider->endpoint.host) ==
            provider->endpoint.catalog_hosts.end();
    if (opts.share_credential_origin && *opts.share_credential_origin != provider->endpoint.host) {
        return std::unexpected(
            "--share-credential-origin " + printable(*opts.share_credential_origin) +
            " does not match the resolved host " + provider->endpoint.host
        );
    }
    if (redirected && !opts.share_credential_origin) {
        return std::unexpected(
            "OpenCode provider '" + printable(name) + "' is redirected by host config to " +
            provider->endpoint.host + "; confirm with --share-credential-origin " +
            provider->endpoint.host
        );
    }
    auto exported = detail::read_opencode_host_auth_export(*paths, name);
    if (!exported) {
        return std::unexpected(exported.error());
    }
    auto secret = opencode_shared_provider_secret(name, *exported);
    if (!secret) {
        return std::unexpected(secret.error());
    }
    // A forwarded variable would hand the sandbox the real secret beside the
    // mediated one; a profile or --env value must not collide with the guest
    // nonce variable either.
    for (const auto& forwarded : opts.environment_names) {
        const char* value = std::getenv(forwarded.c_str());
        if (value != nullptr && secret->value == value) {
            return std::unexpected(
                "--share-credential cannot be combined with --env " + printable(forwarded) +
                ", which carries the shared secret"
            );
        }
        if (std::ranges::find(provider->key_environment_variables, forwarded) !=
            provider->key_environment_variables.end()) {
            return std::unexpected(
                "--share-credential cannot be combined with --env " + printable(forwarded) +
                ", which carries the guest session nonce"
            );
        }
    }
    for (const auto& entry : opts.environment_values) {
        if (entry.value == secret->value) {
            return std::unexpected(
                "--share-credential cannot be combined with environment value " +
                printable(entry.name) + ", which carries the shared secret"
            );
        }
        if (std::ranges::find(provider->key_environment_variables, entry.name) !=
            provider->key_environment_variables.end()) {
            return std::unexpected(
                "--share-credential cannot set environment value " + printable(entry.name) +
                " beside the guest session nonce"
            );
        }
    }
    std::fprintf(
        stderr,
        "glove: sharing the host credential for OpenCode provider '%s' with https://%s:%u%s "
        "only\n",
        name.c_str(),
        provider->endpoint.host.c_str(),
        static_cast<unsigned>(provider->endpoint.port),
        printable(provider->endpoint.base_path).c_str()
    );
    auto nonce = random_session_nonce();
    if (!nonce) {
        return std::unexpected(nonce.error());
    }
    auto endpoint_options = detail::make_shared_provider_endpoint_options(
        provider->endpoint, std::move(secret->value), *nonce
    );
    if (!endpoint_options) {
        return std::unexpected(endpoint_options.error());
    }
    endpoint_options->on_event =
        [sink](const glove::net::endpoint_event& event) -> std::expected<void, std::string> {
        return detail::record_endpoint_event(sink, event);
    };
    endpoint_options->limits = {
        .max_requests = opts.max_model_requests,
        .max_requests_per_minute = opts.max_model_requests_per_minute,
        .max_tokens = opts.max_model_tokens,
    };
    auto endpoint = glove::net::start_credentialed_endpoint(std::move(*endpoint_options));
    if (!endpoint) {
        return std::unexpected(std::string{"credentialed endpoint: "} + endpoint.error());
    }
    auto base_url = (*endpoint)->base_url(glove::net::endpoint_provider::client_placed);
    if (!base_url) {
        return std::unexpected(base_url.error());
    }
    preset_startup startup;
    startup.bridge = glove::container::bridge_endpoint_settings{.port = (*endpoint)->port()};
    startup.opencode_provider = provider->endpoint.name;
    startup.opencode_key_env_vars = provider->key_environment_variables;
    startup.opencode_base_url = *base_url + provider->endpoint.base_path;
    startup.opencode_nonce = *nonce;
    for (const auto& variable : provider->key_environment_variables) {
        startup.environment.push_back(variable + "=" + *nonce);
    }
    startup.endpoint = std::move(*endpoint);
    return startup;
}

// Start the mediated reverse endpoint for `--agent <preset>` and compute the
// environment that steers the client at it. The real provider secret is read
// only here, on the host, and is never placed in the child environment.
auto start_agent_preset(
    const options& opts,
    const glove::container::profile& profile,
    const std::shared_ptr<glove::audit::sink>& sink
) -> std::expected<preset_startup, std::string> {
    preset_startup startup;
    if (opts.share_credential) {
        if (opts.agent_preset == "opencode-shared") {
            return start_shared_opencode_provider(opts, profile, sink);
        }
        if (opts.agent_preset != "pi-shared") {
            return std::unexpected(
                std::string{"--share-credential needs an agent preset: --agent pi (glove shell) "
                            "or --agent opencode (glove exec)"}
            );
        }
        return start_shared_pi_provider(opts, profile, sink);
    }
    if (!opts.agent_preset) {
        if (opts.provider_secret) {
            return std::unexpected(
                std::string{"a provider secret needs an agent preset (--agent or profile agent)"}
            );
        }
        return startup;
    }
    auto definition = preset_definition_for(*opts.agent_preset);
    if (!definition) {
        return std::unexpected(
            std::string{"unknown --agent preset '"} + *opts.agent_preset +
            "'; expected claude-code, codex, or pi"
        );
    }
    // The sandbox exposes exactly one loopback bridge destination, so a
    // credentialed endpoint cannot coexist with raw CONNECT egress. Allowing
    // both would also let the agent bypass injection and inspection.
    if (!opts.egress.empty()) {
        return std::unexpected(
            std::string{"--agent "} + std::string{definition->label} +
            " cannot be combined with --egress-allow: the sandbox has one loopback bridge "
            "destination, and a credentialed upstream must not also be reachable over raw "
            "CONNECT egress"
        );
    }
    const std::string api_key_env{definition->api_key_env};
    // Reject host-credential-shaped selections. `--env` cannot smuggle a real
    // provider secret or a base-URL override past the mediated endpoint.
    std::vector<std::string_view> selected{
        opts.environment_names.begin(), opts.environment_names.end()
    };
    for (const auto& entry : opts.environment_values) {
        selected.emplace_back(entry.name);
    }
    for (const std::string_view name : selected) {
        for (const std::string_view reserved : {
                 std::string_view{"ANTHROPIC_API_KEY"},
                 std::string_view{"ANTHROPIC_AUTH_TOKEN"},
                 std::string_view{"ANTHROPIC_BASE_URL"},
                 std::string_view{"OPENAI_API_KEY"},
                 std::string_view{"OPENAI_BASE_URL"},
             }) {
            if (name == reserved) {
                return std::unexpected(
                    std::string{"--env "} + std::string{name} +
                    " cannot be combined with "
                    "--agent: the mediated endpoint owns provider credentials and base URLs"
                );
            }
        }
    }
    std::string secret;
    if (opts.provider_secret) {
        // A file secret must stay outside every grant, or the agent could
        // read the credential the endpoint is keeping from it.
        std::vector<std::string> exposed;
        for (const auto& rule : profile.filesystem) {
            exposed.push_back(rule.path);
        }
        auto resolved =
            detail::resolve_secret(*opts.provider_secret, invoking_user_home(), exposed);
        if (!resolved) {
            return std::unexpected(resolved.error());
        }
        secret = std::move(*resolved);
    } else {
        const char* value = std::getenv(api_key_env.c_str());
        if (value == nullptr || *value == '\0') {
            return std::unexpected(
                std::string{"--agent "} + std::string{definition->label} +
                " requires the host environment variable " + api_key_env +
                " or a profile secrets.provider"
            );
        }
        secret = value;
    }
    auto nonce = random_session_nonce();
    if (!nonce) {
        return std::unexpected(nonce.error());
    }

    auto endpoint_options =
        detail::make_provider_endpoint_options(definition->surface, std::move(secret), *nonce);
    if (!endpoint_options) {
        return std::unexpected(endpoint_options.error());
    }
    endpoint_options->on_event =
        [sink](const glove::net::endpoint_event& event) -> std::expected<void, std::string> {
        return detail::record_endpoint_event(sink, event);
    };
    endpoint_options->limits = {
        .max_requests = opts.max_model_requests,
        .max_requests_per_minute = opts.max_model_requests_per_minute,
        .max_tokens = opts.max_model_tokens,
    };

    auto endpoint = glove::net::start_credentialed_endpoint(std::move(*endpoint_options));
    if (!endpoint) {
        return std::unexpected(std::string{"credentialed endpoint: "} + endpoint.error());
    }
    auto base_url = (*endpoint)->base_url(definition->provider);
    if (!base_url) {
        return std::unexpected(base_url.error());
    }
    // The sandbox loopback bridge advertises the same port number in the
    // child's private network namespace, so one port describes both ends.
    startup.bridge = glove::container::bridge_endpoint_settings{
        .port = (*endpoint)->port(),
    };
    startup.environment.push_back(std::string{definition->base_url_env} + "=" + *base_url);
    startup.environment.push_back(api_key_env + "=" + *nonce);
    startup.endpoint = std::move(*endpoint);
    // Drop the real credential from this process's environment now that the
    // endpoint owns it. Otherwise it lingers and is inherited by every child
    // this process starts, including the optional herdr reporter, which is
    // spawned with ::environ.
    ::unsetenv(api_key_env.c_str());
    return startup;
}

// Point the guest Pi provider at the credentialed endpoint. Fails closed: a
// launch whose shared provider cannot be routed through the endpoint is refused.
auto stage_mediated_pi_provider(
    const glove::container::profile& profile, const preset_startup& preset
) -> std::expected<void, std::string> {
    if (!profile.home_dir) {
        return std::unexpected(std::string{"--share-credential needs a private sandbox HOME"});
    }
    const auto guest_pi_dir = std::filesystem::path{*profile.home_dir} / ".pi" / "agent";
    std::error_code ec;
    std::filesystem::create_directories(guest_pi_dir, ec);
    if (ec) {
        return std::unexpected("cannot create the guest Pi directory: " + ec.message());
    }
    const auto models_path = guest_pi_dir / "models.json";
    std::string current;
    if (std::filesystem::exists(std::filesystem::symlink_status(models_path, ec))) {
        auto text = read_small_file(models_path);
        if (!text) {
            return std::unexpected(std::string{"cannot read the guest Pi models.json"});
        }
        current = std::move(*text);
    }
    auto mediated = mediate_pi_provider(
        current, preset.pi_models_provider, preset.pi_base_url, preset.pi_nonce
    );
    if (!mediated) {
        return std::unexpected("cannot route the shared provider: " + mediated.error());
    }
    if (!replace_file_0600(models_path, *mediated)) {
        return std::unexpected(std::string{"cannot write the guest Pi models.json"});
    }
    return {};
}

// Point the guest OpenCode provider at the credentialed endpoint. The guest
// config carries only the loopback base URL and nonce-bearing key variables.
auto stage_mediated_opencode_provider(
    const glove::container::profile& profile, const preset_startup& preset
) -> std::expected<void, std::string> {
    if (!profile.home_dir) {
        return std::unexpected(std::string{"--share-credential needs a private sandbox HOME"});
    }
    auto staged = detail::stage_opencode_shared_provider(
        std::filesystem::path{*profile.home_dir},
        preset.opencode_provider,
        preset.opencode_key_env_vars,
        preset.opencode_base_url
    );
    if (!staged) {
        return std::unexpected(staged.error());
    }
    return {};
}

class herdr_reporter final {
public:
    herdr_reporter(const herdr_reporter&) = delete;
    herdr_reporter& operator=(const herdr_reporter&) = delete;
    herdr_reporter(herdr_reporter&&) = delete;
    herdr_reporter& operator=(herdr_reporter&&) = delete;

    static auto create(bool enabled, std::string_view agent_name)
        -> std::expected<std::unique_ptr<herdr_reporter>, std::string> {
        if (!enabled) {
            return std::unique_ptr<herdr_reporter>{};
        }
        const char* herdr_env = std::getenv("HERDR_ENV");
        const char* pane_id = std::getenv("HERDR_PANE_ID");
        if (herdr_env == nullptr || std::string_view{herdr_env} != "1" || pane_id == nullptr ||
            *pane_id == '\0') {
            return std::unexpected(
                std::string{"--herdr requested but HERDR_ENV=1 and HERDR_PANE_ID are not set"}
            );
        }
        std::string bin = "herdr";
        if (const char* bin_path = std::getenv("HERDR_BIN_PATH");
            bin_path != nullptr && *bin_path != '\0') {
            bin = bin_path;
        }
        std::string normalized_name = std::filesystem::path{agent_name}.filename().string();
        if (normalized_name.empty()) {
            normalized_name = "agent";
        }
        auto reporter = std::unique_ptr<herdr_reporter>(
            new herdr_reporter(std::move(bin), pane_id, std::move(normalized_name))
        );
        reporter->report("working");
        return reporter;
    }

    ~herdr_reporter() {
        if (!pane_id_.empty()) {
            report("done");
            release();
        }
    }

    void report(std::string_view state) const {
        run_command({
            "pane",
            "report-agent",
            pane_id_,
            "--source",
            "glove:sandbox",
            "--agent",
            agent_name_,
            "--state",
            std::string{state},
        });
    }

    void release() const {
        run_command({
            "pane",
            "release-agent",
            pane_id_,
            "--source",
            "glove:sandbox",
            "--agent",
            agent_name_,
        });
    }

private:
    herdr_reporter(std::string bin, std::string pane_id, std::string agent_name)
        : bin_{std::move(bin)}, pane_id_{std::move(pane_id)}, agent_name_{std::move(agent_name)} {}

    void run_command(const std::vector<std::string>& args) const {
        std::vector<char*> c_args;
        c_args.reserve(args.size() + 2);
        c_args.push_back(const_cast<char*>(bin_.c_str()));
        for (const auto& arg : args) {
            c_args.push_back(const_cast<char*>(arg.c_str()));
        }
        c_args.push_back(nullptr);

        pid_t pid = 0;
        // Its own process group, so a signal aimed at glove (or a terminal
        // hangup) is not also delivered to the reporter.
        ::posix_spawnattr_t attr{};
        if (::posix_spawnattr_init(&attr) != 0) {
            std::fprintf(stderr, "glove: herdr spawn attributes could not be initialized\n");
            return;
        }
        static_cast<void>(::posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP));
        static_cast<void>(::posix_spawnattr_setpgroup(&attr, 0));
        const int spawn_rc =
            ::posix_spawnp(&pid, bin_.c_str(), nullptr, &attr, c_args.data(), ::environ);
        ::posix_spawnattr_destroy(&attr);
        if (spawn_rc != 0) {
            std::fprintf(
                stderr, "glove: herdr report failed to spawn: %s\n", std::strerror(spawn_rc)
            );
            return;
        }

        // Report the state, but never block the agent on it. A hung herdr must
        // not hold up launch or teardown, so the wait is bounded and the child
        // is killed by process group if it overruns.
        constexpr auto reporter_timeout = std::chrono::milliseconds{5000};
        const auto deadline = std::chrono::steady_clock::now() + reporter_timeout;
        int status = 0;
        bool reaped = false;
        while (std::chrono::steady_clock::now() < deadline) {
            const auto result = ::waitpid(pid, &status, WNOHANG);
            if (result == pid) {
                reaped = true;
                break;
            }
            if (result < 0 && errno != EINTR) {
                break;
            }
            ::usleep(10'000);
        }
        if (!reaped) {
            std::fprintf(stderr, "glove: herdr command exceeded its deadline; killing it\n");
            static_cast<void>(::kill(-pid, SIGKILL));
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            return;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            std::fprintf(
                stderr, "glove: herdr command returned non-zero exit status (%d)\n", status
            );
        }
    }

    std::string bin_;
    std::string pane_id_;
    std::string agent_name_;
};

class socket_mcp_transport final : public glove::mcp::transport {
public:
    static constexpr std::size_t kMaxFrameBytes = 16U * 1024U * 1024U;

    socket_mcp_transport(int fd, const std::atomic<bool>& stopping) noexcept
        : fd_{fd}, stopping_{stopping} {}

    ~socket_mcp_transport() override {
        if (fd_ >= 0) {
            (void)::close(fd_);
        }
    }

    auto send(std::string_view frame) -> std::expected<void, std::string> override {
        std::string line{frame};
        line.push_back('\n');
        std::size_t sent = 0;
        while (sent < line.size()) {
            const ::ssize_t n = ::send(fd_, line.data() + sent, line.size() - sent, MSG_NOSIGNAL);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(std::string{"mcp socket write: "} + std::strerror(errno));
            }
            sent += static_cast<std::size_t>(n);
        }
        return {};
    }

    auto recv() -> std::expected<std::string, std::string> override {
        for (;;) {
            const auto nl = buffer_.find('\n');
            if (nl != std::string::npos) {
                std::string line = buffer_.substr(0, nl);
                if (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                buffer_.erase(0, nl + 1U);
                return line;
            }
            if (stopping_.load()) {
                return std::unexpected(std::string{"EOF"});
            }
            ::pollfd pfd{.fd = fd_, .events = POLLIN, .revents = 0};
            const int ready = ::poll(&pfd, 1, 100);
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(std::string{"mcp socket poll: "} + std::strerror(errno));
            }
            if (ready == 0) {
                continue;
            }
            std::array<char, 4096> chunk{};
            const ::ssize_t n = ::recv(fd_, chunk.data(), chunk.size(), 0);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(std::string{"mcp socket read: "} + std::strerror(errno));
            }
            if (n == 0) {
                if (!buffer_.empty()) {
                    std::string tail = std::move(buffer_);
                    buffer_.clear();
                    return tail;
                }
                return std::unexpected(std::string{"EOF"});
            }
            if (buffer_.size() + static_cast<std::size_t>(n) > kMaxFrameBytes) {
                return std::unexpected(std::string{"mcp socket frame exceeds 16 MiB limit"});
            }
            buffer_.append(chunk.data(), static_cast<std::size_t>(n));
        }
    }

private:
    int fd_ = -1;
    const std::atomic<bool>& stopping_;
    std::string buffer_;
};

class mcp_socket_bridge {
public:
    static auto start(
        const std::filesystem::path& sock_path,
        glove::kernel::registry& registry,
        std::shared_ptr<glove::policy::engine> policy,
        std::shared_ptr<glove::audit::sink> sink
    ) -> std::expected<std::unique_ptr<mcp_socket_bridge>, std::string> {
        if (sock_path.string().size() >= sizeof(::sockaddr_un{}.sun_path)) {
            return std::unexpected(std::string{"MCP socket path is too long"});
        }
#if defined(SOCK_CLOEXEC)
        const int listen_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
        const int listen_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
#endif
        if (listen_fd < 0) {
            return std::unexpected(std::string{"socket(AF_UNIX): "} + std::strerror(errno));
        }
        (void)::fcntl(listen_fd, F_SETFD, FD_CLOEXEC);
        ::unlink(sock_path.c_str());
        ::sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1U);
        if (::bind(listen_fd, reinterpret_cast<const ::sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::chmod(sock_path.c_str(), 0600) != 0 || ::listen(listen_fd, 8) != 0) {
            const int saved = errno;
            (void)::close(listen_fd);
            (void)::unlink(sock_path.c_str());
            return std::unexpected(std::string{"bind/listen MCP socket: "} + std::strerror(saved));
        }
        return std::unique_ptr<mcp_socket_bridge>(new mcp_socket_bridge(
            listen_fd, sock_path, registry, std::move(policy), std::move(sink)
        ));
    }

    ~mcp_socket_bridge() {
        stopping_.store(true);
        if (worker_.joinable()) {
            worker_.join();
        }
        if (listen_fd_ >= 0) {
            (void)::close(listen_fd_);
            listen_fd_ = -1;
        }
        (void)::unlink(sock_path_.c_str());
    }

private:
    mcp_socket_bridge(
        int listen_fd,
        std::filesystem::path sock_path,
        glove::kernel::registry& registry,
        std::shared_ptr<glove::policy::engine> policy,
        std::shared_ptr<glove::audit::sink> sink
    )
        : listen_fd_{listen_fd},
          sock_path_{std::move(sock_path)},
          registry_{registry},
          policy_{std::move(policy)},
          sink_{std::move(sink)},
          worker_{[this] { serve_loop(); }} {}

    void serve_loop() {
        while (!stopping_.load()) {
            ::pollfd pfd{.fd = listen_fd_, .events = POLLIN, .revents = 0};
            const int ready = ::poll(&pfd, 1, 100);
            if (ready <= 0) {
                continue;
            }
            const int client_fd = ::accept(listen_fd_, nullptr, nullptr);
            if (client_fd < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            (void)::fcntl(client_fd, F_SETFD, FD_CLOEXEC);
            socket_mcp_transport transport{client_fd, stopping_};
            glove::kernel::server::options server_options{
                .identity = {.name = "glove", .version = std::string{glove::version}},
                .policy = policy_,
                .audit = sink_,
            };
            glove::kernel::server server{transport, registry_, std::move(server_options)};
            (void)server.run();
        }
    }

    int listen_fd_ = -1;
    std::filesystem::path sock_path_;
    glove::kernel::registry& registry_;
    std::shared_ptr<glove::policy::engine> policy_;
    std::shared_ptr<glove::audit::sink> sink_;
    std::atomic<bool> stopping_{false};
    std::thread worker_;
};

auto json_quote_string(std::string_view text) -> std::string {
    std::string out = "\"";
    static constexpr char kHex[] = "0123456789abcdef";
    for (const char ch : text) {
        switch (ch) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\b':
            out += "\\b";
            break;
        case '\f':
            out += "\\f";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default: {
            const auto b = static_cast<unsigned char>(ch);
            if (b < 0x20U) {
                out += "\\u00";
                out.push_back(kHex[(b >> 4U) & 0x0FU]);
                out.push_back(kHex[b & 0x0FU]);
            } else {
                out.push_back(ch);
            }
            break;
        }
        }
    }
    out.push_back('"');
    return out;
}

auto resolve_self_executable() -> std::optional<std::filesystem::path> {
    std::error_code ec;
#if defined(__APPLE__)
    std::uint32_t size = 0;
    if (::_NSGetExecutablePath(nullptr, &size) != -1 || size == 0 || size > 64U * 1024U) {
        return std::nullopt;
    }
    std::vector<char> buf(size);
    if (::_NSGetExecutablePath(buf.data(), &size) != 0) {
        return std::nullopt;
    }
    auto canon = std::filesystem::canonical(buf.data(), ec);
    if (ec) {
        return std::nullopt;
    }
    return canon;
#else
    auto canon = std::filesystem::canonical("/proc/self/exe", ec);
    if (ec) {
        return std::nullopt;
    }
    return canon;
#endif
}

void write_guest_mcp_configs(
    const glove::container::profile& profile,
    const std::filesystem::path& glove_exe,
    const std::filesystem::path& sock_path
) noexcept {
    if (!profile.home_dir) {
        return;
    }
    std::error_code ec;
    const std::filesystem::path guest_home{*profile.home_dir};
    const std::string mcp_json = "{\n"
                                 "  \"mcpServers\": {\n"
                                 "    \"glove\": {\n"
                                 "      \"command\": " +
                                 json_quote_string(glove_exe.string()) +
                                 ",\n"
                                 "      \"args\": [\"mcp-bridge\", " +
                                 json_quote_string(sock_path.string()) +
                                 "],\n"
                                 "      \"directTools\": true\n"
                                 "    }\n"
                                 "  }\n"
                                 "}\n";
    for (const auto& rel : {
             std::filesystem::path{".pi"} / "agent" / "mcp.json",
             std::filesystem::path{".pi"} / "agent" / "mcp-adapter.json",
             std::filesystem::path{".gemini"} / "antigravity-cli" / "mcp_config.json",
             std::filesystem::path{".claude.json"},
         }) {
        const auto dst = guest_home / rel;
        std::filesystem::create_directories(dst.parent_path(), ec);
        std::ofstream out(dst, std::ios::binary | std::ios::trunc);
        if (out) {
            out << mcp_json;
            out.close();
            std::filesystem::permissions(
                dst,
                std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                std::filesystem::perm_options::replace,
                ec
            );
        }
    }
}

} // namespace

#if defined(__APPLE__)
namespace {

// Sandbox denial telemetry is observation only: it never stops, delays past
// its stated bounds, or fails a launch. A person at a terminal is told while
// the CLI waits; anyone is told when telemetry is missing or incomplete.
// Nothing is printed while the agent runs, since it may own the terminal.
void print_denial_notice(detail::denial_notice what, std::string_view reason = {}) {
    const auto line = detail::denial_notice_line(what, reason);
    static_cast<void>(std::fputs(line.c_str(), stderr));
    static_cast<void>(std::fflush(stderr));
}

// The invoking user's home directory as the kernel names it, or empty.
auto host_home() -> std::string {
    std::vector<char> buffer(16384);
    struct ::passwd account{};
    struct ::passwd* found = nullptr;
    if (::getpwuid_r(::geteuid(), &account, buffer.data(), buffer.size(), &found) != 0 ||
        found == nullptr || found->pw_dir == nullptr) {
        return {};
    }
    std::error_code ec;
    const auto home = std::filesystem::weakly_canonical(found->pw_dir, ec);
    return ec ? std::string{} : home.string();
}

// How this launch's denial targets are classified: its writable grants, the
// user's home, and its decoys, each as the kernel resolves it.
auto launch_denial_context(
    const glove::container::profile& profile, std::span<const std::filesystem::path> decoys
) -> glove::container::denial_context {
    std::error_code ec;
    std::vector<std::string> roots;
    for (const auto& rule : profile.filesystem) {
        if (!rule.writable) {
            continue;
        }
        const std::filesystem::path root{rule.path};
        const auto canonical_root = std::filesystem::weakly_canonical(root, ec);
        roots.push_back(ec ? root.string() : canonical_root.string());
    }
    std::vector<std::string> decoy_targets;
    for (const auto& decoy : decoys) {
        const auto canonical_decoy = std::filesystem::weakly_canonical(decoy, ec);
        decoy_targets.push_back(ec ? decoy.string() : canonical_decoy.string());
    }
    return glove::container::make_denial_context(roots, host_home(), decoy_targets);
}

// Attaches the operator's --denial-model as a shadow decider. A model that
// cannot be used is recorded and reported, and the launch runs without one:
// detection is never something a launch depends on.
void attach_shadow_decider(
    const options& opts,
    const glove::container::profile& profile,
    std::span<const std::filesystem::path> decoys,
    detail::denial_audit_writer& denial_writer
) {
    if (!opts.denial_model) {
        return;
    }
    auto decider = detail::load_shadow_decider(
        *opts.denial_model, glove::container::exposed_grant_paths(profile)
    );
    if (!decider) {
        denial_writer.record_decider_unavailable(decider.error());
        const std::string line =
            "glove: " + decider.error() + "; the agent still runs sandboxed, without a decider\n";
        static_cast<void>(std::fputs(line.c_str(), stderr));
        return;
    }
    denial_writer.attach_decider(std::move(*decider), launch_denial_context(profile, decoys));
}

// Opens the operator's --denial-trace file, or returns null when none was
// asked for. The file must not be reachable through any mount of the final
// profile, or the agent could read or rewrite its own training record.
auto open_denial_trace(
    const options& opts,
    const glove::container::profile& profile,
    std::span<const std::filesystem::path> decoys
) -> std::expected<std::unique_ptr<detail::denial_trace_writer>, std::string> {
    if (!opts.denial_trace) {
        return nullptr;
    }
    std::error_code ec;
    const auto absolute = std::filesystem::absolute(*opts.denial_trace, ec);
    if (ec || !absolute.has_filename()) {
        return std::unexpected(std::string{"denial trace path is not a file path"});
    }
    const auto parent = std::filesystem::weakly_canonical(absolute.parent_path(), ec);
    if (ec) {
        return std::unexpected(std::string{"denial trace directory cannot be resolved"});
    }
    const auto resolved = parent / absolute.filename();
    for (const auto& rule : profile.filesystem) {
        const std::filesystem::path root{rule.path};
        auto canonical_root = std::filesystem::weakly_canonical(root, ec);
        if (ec) {
            canonical_root = root;
        }
        if (path_within(resolved, root) || path_within(resolved, canonical_root) ||
            path_within(absolute, root)) {
            return std::unexpected(
                std::string{"denial trace destination is exposed by launch profile mount: '"} +
                rule.path + "'"
            );
        }
    }
    return detail::denial_trace_writer::create(resolved, launch_denial_context(profile, decoys));
}

auto start_denial_telemetry(
    detail::denial_audit_writer& denial_writer,
    detail::denial_trace_writer* trace,
    glove::container::profile& profile
) -> std::unique_ptr<glove::container::denial_monitor> {
    const bool terminal = ::isatty(STDERR_FILENO) == 1;
    if (terminal) {
        print_denial_notice(detail::denial_notice::starting);
    }
    auto denial_monitor = glove::container::denial_monitor::start({
        .on_denial =
            [&denial_writer, trace](const auto& denial) {
                denial_writer.on_denial(denial);
                if (trace != nullptr) {
                    trace->on_denial(denial);
                }
            },
        .on_degraded =
            [&denial_writer](std::string_view reason) { denial_writer.on_degraded(reason); },
    });
    denial_writer.record_start(denial_monitor->state(), denial_monitor->reason());
    if (denial_monitor->state() == glove::container::denial_telemetry_state::unavailable) {
        print_denial_notice(detail::denial_notice::unavailable, denial_monitor->reason());
    } else if (terminal) {
        print_denial_notice(detail::denial_notice::live);
    }
    if (!denial_monitor->tag().empty()) {
        profile.denial_tag = denial_monitor->tag();
    }
    return denial_monitor;
}

auto finish_denial_telemetry(
    detail::denial_audit_writer& denial_writer,
    detail::denial_trace_writer* trace,
    glove::container::denial_monitor& denial_monitor
) -> std::expected<void, std::string> {
    if (::isatty(STDERR_FILENO) == 1 &&
        denial_monitor.state() == glove::container::denial_telemetry_state::live) {
        print_denial_notice(detail::denial_notice::stopping);
    }
    const auto report = denial_monitor.finish();
    if (report.state == glove::container::denial_telemetry_state::degraded) {
        print_denial_notice(detail::denial_notice::degraded, report.reason);
    }
    auto audited = denial_writer.finish(report);
    auto traced = trace != nullptr ? trace->finish(report) : std::expected<void, std::string>{};
    if (!audited) {
        return audited;
    }
    return traced;
}

} // namespace
#endif

// Plants this launch's decoys outside every grant of the final profile,
// after removing what crashed launches left behind. They are removed when
// the returned set goes out of scope.
auto plant_launch_decoys(
    const options& opts,
    const glove::container::profile& profile,
    const std::shared_ptr<glove::audit::sink>& sink
) -> std::expected<detail::decoy_set, std::string> {
    if (opts.decoys.empty()) {
        return detail::decoy_set{};
    }
    auto directory = detail::decoy_journal_directory();
    if (!directory) {
        return std::unexpected("decoys: " + directory.error());
    }
    static_cast<void>(detail::sweep_stale_decoys(*directory));
    std::vector<std::string> exposed;
    for (const auto& rule : profile.filesystem) {
        exposed.push_back(rule.path);
    }
    auto planted = detail::decoy_set::plant(opts.decoys, exposed, *directory);
    if (!planted) {
        return std::unexpected(planted.error());
    }
    if (auto audited = record(
            sink,
            glove::audit::action::control,
            "decoys_planted:" + std::to_string(planted->paths().size())
        );
        !audited) {
        return std::unexpected("audit decoys: " + audited.error());
    }
    return planted;
}

auto execute(const options& opts) -> std::expected<int, std::string> {
    if (opts.agent_argv.empty()) {
        return std::unexpected(std::string{"runner: agent_argv is required"});
    }
    if (opts.share_credential) {
        return std::unexpected(
            std::string{"--share-credential is supported only by glove shell --agent pi"}
        );
    }
    if (opts.provider_secret) {
        return std::unexpected(
            std::string{"a provider secret applies to glove exec or shell with an agent preset"}
        );
    }
#if !defined(__APPLE__)
    if (opts.denial_trace) {
        return std::unexpected(std::string{"denial traces are recorded on macOS only"});
    }
    if (opts.denial_model) {
        return std::unexpected(std::string{"denial models are evaluated on macOS only"});
    }
#endif
    auto runtime = private_runtime::create();
    if (!runtime) {
        return std::unexpected(runtime.error());
    }
    auto profile = prepare_profile(opts, runtime->root());
    if (!profile) {
        return std::unexpected(profile.error());
    }
    auto registry = build_registry(opts.upstreams, profile->service_ports);
    if (!registry) {
        return std::unexpected(registry.error());
    }
    auto audit_path = audit_destination(opts.audit_log, *profile);
    if (!audit_path) {
        return std::unexpected(audit_path.error());
    }
    const bool is_default_log = !opts.audit_log.has_value() && audit_path->has_value();
    auto sink = build_audit_sink(*audit_path, is_default_log);
    if (!sink) {
        return std::unexpected(sink.error());
    }
    std::shared_ptr<glove::policy::engine> policy = glove::policy::make_jsonpath_engine(
        {.allow = opts.allow,
         .deny = {},
         .prefix_rules = opts.prefix_rules,
         .default_decision = glove::policy::decision::deny}
    );
    auto proxy = start_egress(opts, *profile, *sink);
    if (!proxy) {
        return std::unexpected(proxy.error());
    }
    auto spawner = glove::container::make_default_spawner();
    if (!spawner) {
        return std::unexpected(std::string{"no platform spawner available"});
    }
    if (audit_path && *audit_path) {
        for (const auto& rule : profile->filesystem) {
            if (path_within(**audit_path, std::filesystem::path{rule.path})) {
                return std::unexpected(
                    std::string{"audit destination is exposed by final launch profile mount: '"} +
                    rule.path + "'"
                );
            }
        }
    }

    auto decoys = plant_launch_decoys(opts, *profile, *sink);
    if (!decoys) {
        return std::unexpected(decoys.error());
    }
#if defined(__APPLE__)
    auto denial_trace = open_denial_trace(opts, *profile, decoys->paths());
    if (!denial_trace) {
        return std::unexpected(denial_trace.error());
    }
    detail::denial_audit_writer denial_writer{*sink};
    denial_writer.watch_decoys(decoys->paths());
    attach_shadow_decider(opts, *profile, decoys->paths(), denial_writer);
    auto denial_monitor = start_denial_telemetry(denial_writer, denial_trace->get(), *profile);
#endif
    if (auto audited = record(*sink, glove::audit::action::agent_launch, opts.agent_argv.front());
        !audited) {
        return std::unexpected(std::string{"audit launch: "} + audited.error());
    }
    auto handle = spawner->spawn(*profile, opts.agent_argv);
    if (!handle) {
        return std::unexpected(std::string{"spawn: "} + handle.error());
    }
    glove::kernel::server::options server_options{
        .identity = {.name = "glove", .version = std::string{glove::version}},
        .policy = std::move(policy),
        .audit = *sink,
    };
    glove::kernel::server server{(*handle)->transport(), **registry, std::move(server_options)};
    if (auto ran = server.run(); !ran) {
        return std::unexpected(std::string{"kernel: "} + ran.error());
    }
    auto exit_code = (*handle)->wait();
#if defined(__APPLE__)
    auto denial_audit =
        finish_denial_telemetry(denial_writer, denial_trace->get(), *denial_monitor);
#endif
    auto recorded = detail::record_agent_exit(*sink, exit_code, (*handle)->reaped_exit_code());
#if defined(__APPLE__)
    if (recorded && !denial_audit) {
        return std::unexpected(denial_audit.error());
    }
#endif
    return recorded;
}

auto exec(const options& opts) -> std::expected<int, std::string> {
    if (opts.agent_argv.empty()) {
        return std::unexpected(std::string{"runner: agent_argv is required"});
    }
#if !defined(__APPLE__)
    if (opts.denial_trace) {
        return std::unexpected(std::string{"denial traces are recorded on macOS only"});
    }
    if (opts.denial_model) {
        return std::unexpected(std::string{"denial models are evaluated on macOS only"});
    }
#endif
    auto runtime = private_runtime::create();
    if (!runtime) {
        return std::unexpected(runtime.error());
    }
    auto profile = prepare_profile(opts, runtime->root());
    if (!profile) {
        return std::unexpected(profile.error());
    }
    auto audit_path = audit_destination(opts.audit_log, *profile);
    if (!audit_path) {
        return std::unexpected(audit_path.error());
    }
    const bool is_default_log = !opts.audit_log.has_value() && audit_path->has_value();
    auto sink = build_audit_sink(*audit_path, is_default_log);
    if (!sink) {
        return std::unexpected(sink.error());
    }
    auto proxy = start_egress(opts, *profile, *sink);
    if (!proxy) {
        return std::unexpected(proxy.error());
    }

    auto preset = start_agent_preset(opts, *profile, *sink);
    if (!preset) {
        return std::unexpected(preset.error());
    }
    if (!preset->pi_models_provider.empty()) {
        if (auto staged = stage_mediated_pi_provider(*profile, *preset); !staged) {
            return std::unexpected(staged.error());
        }
    }
    if (!preset->opencode_provider.empty()) {
        if (auto staged = stage_mediated_opencode_provider(*profile, *preset); !staged) {
            return std::unexpected(staged.error());
        }
    }
    // --bridge-port cannot apply when a credential bridge or the egress proxy
    // takes the endpoint; refuse it instead of dropping it silently.
    if (opts.bridge_port && (preset->bridge || profile->proxy)) {
        return std::unexpected(
            std::string{"--bridge-port cannot be used with "} +
            (opts.share_credential ? "--share-credential"
             : preset->bridge      ? "a provider-secret credential bridge"
                                   : "egress") +
            "; use --service-port for plain loopback services"
        );
    }
    if (preset->bridge) {
        profile->bridge_endpoint = *preset->bridge;
        profile->environment.insert(
            profile->environment.end(), preset->environment.begin(), preset->environment.end()
        );
        // Re-validate so the credentialed-endpoint/egress mutual exclusion and
        // environment rules are enforced on the exact launch profile.
        auto revalidated = glove::container::validate(*profile);
        if (!revalidated) {
            return std::unexpected(std::string{"profile: "} + revalidated.error());
        }
        *profile = std::move(*revalidated);
    } else if (!profile->proxy) {
        std::optional<std::uint16_t> target_port = opts.bridge_port;
        if (!target_port && opts.seed_guest_agent_home && profile->home_dir) {
            target_port = detect_loopback_port_in_models_json(
                std::filesystem::path{*profile->home_dir} / ".pi" / "agent" / "models.json"
            );
        }
        if (target_port && *target_port != 0) {
            profile->bridge_endpoint =
                glove::container::bridge_endpoint_settings{.port = *target_port};
            auto revalidated = glove::container::validate(*profile);
            if (!revalidated) {
                return std::unexpected(std::string{"profile: "} + revalidated.error());
            }
            *profile = std::move(*revalidated);
        }
    }

    auto reporter = herdr_reporter::create(opts.herdr, opts.agent_argv.front());
    if (!reporter) {
        return std::unexpected(reporter.error());
    }

    std::optional<private_runtime> mcp_runtime;
    std::unique_ptr<glove::kernel::registry> mcp_registry;
    std::unique_ptr<mcp_socket_bridge> mcp_bridge;
    if (!opts.upstreams.empty() || !opts.allow.empty() || !opts.prefix_rules.empty()) {
        auto created_mcp_dir = private_runtime::create();
        if (!created_mcp_dir) {
            return std::unexpected(created_mcp_dir.error());
        }
        mcp_runtime.emplace(std::move(*created_mcp_dir));
        auto built_reg = build_registry(opts.upstreams, profile->service_ports);
        if (!built_reg) {
            return std::unexpected(built_reg.error());
        }
        mcp_registry = std::move(*built_reg);
        std::vector<std::string> effective_allow = opts.allow;
        if (effective_allow.empty() && !opts.prefix_rules.empty()) {
            for (const auto& rule : opts.prefix_rules) {
                if (std::ranges::find(effective_allow, rule.tool_name) == effective_allow.end()) {
                    effective_allow.push_back(rule.tool_name);
                }
            }
        }
        const auto default_mcp_decision = (effective_allow.empty() && !opts.upstreams.empty())
                                              ? glove::policy::decision::allow
                                              : glove::policy::decision::deny;
        std::shared_ptr<glove::policy::engine> policy = glove::policy::make_jsonpath_engine(
            {.allow = std::move(effective_allow),
             .deny = {},
             .prefix_rules = opts.prefix_rules,
             .default_decision = default_mcp_decision}
        );
        const auto sock_path = mcp_runtime->root() / "glove-mcp.sock";
        auto started_bridge =
            mcp_socket_bridge::start(sock_path, *mcp_registry, std::move(policy), *sink);
        if (!started_bridge) {
            return std::unexpected(started_bridge.error());
        }
        mcp_bridge = std::move(*started_bridge);
        profile->allow_loopback_listen = true;
        profile->filesystem.push_back({.path = mcp_runtime->root().string(), .writable = false});
        // connect() to the bridge socket is network-outbound; validate() stores
        // the canonical form because SBPL matches the resolved path.
        profile->unix_socket_endpoint = sock_path.string();
        profile->environment.push_back("GLOVE_MCP_SOCKET=" + sock_path.string());
        if (auto self_exe = resolve_self_executable(); self_exe && self_exe->has_parent_path()) {
            const std::string self_dir = self_exe->parent_path().string();
            bool covered = false;
            for (const auto& rule : profile->filesystem) {
                if (path_within(self_exe->parent_path(), std::filesystem::path{rule.path})) {
                    covered = true;
                    break;
                }
            }
            if (!covered) {
                profile->filesystem.push_back({.path = self_dir, .writable = false});
            }
            write_guest_mcp_configs(*profile, *self_exe, sock_path);
        }
        auto revalidated = glove::container::validate(*profile);
        if (!revalidated) {
            return std::unexpected(std::string{"profile: "} + revalidated.error());
        }
        *profile = std::move(*revalidated);
    }

    if (audit_path && *audit_path) {
        for (const auto& rule : profile->filesystem) {
            if (path_within(**audit_path, std::filesystem::path{rule.path})) {
                return std::unexpected(
                    std::string{"audit destination is exposed by final launch profile mount: '"} +
                    rule.path + "'"
                );
            }
        }
    }

    auto decoys = plant_launch_decoys(opts, *profile, *sink);
    if (!decoys) {
        return std::unexpected(decoys.error());
    }
#if defined(__APPLE__)
    auto denial_trace = open_denial_trace(opts, *profile, decoys->paths());
    if (!denial_trace) {
        return std::unexpected(denial_trace.error());
    }
    detail::denial_audit_writer denial_writer{*sink};
    denial_writer.watch_decoys(decoys->paths());
    attach_shadow_decider(opts, *profile, decoys->paths(), denial_writer);
    auto denial_monitor = start_denial_telemetry(denial_writer, denial_trace->get(), *profile);
#endif
    if (auto audited = record(*sink, glove::audit::action::agent_launch, opts.agent_argv.front());
        !audited) {
        return std::unexpected(std::string{"audit launch: "} + audited.error());
    }
    std::mutex escape_audit_mutex;
    std::optional<std::string> escape_audit_error;
    auto exit_code = glove::container::exec_contained(
        *profile,
        opts.agent_argv,
        [sink = *sink,
         &escape_audit_mutex,
         &escape_audit_error](const glove::container::containment_escape_event& escape_event) {
            const std::string detail = escape_event.mechanism + ":" + escape_event.detail +
                                       " (pid=" + std::to_string(escape_event.pid) + ")";
            if (auto audited = record(
                    sink,
                    glove::audit::action::control,
                    "seccomp_escape_detected",
                    glove::mcp::tool_call_status::execution_error,
                    detail
                );
                !audited) {
                const std::scoped_lock lock{escape_audit_mutex};
                if (!escape_audit_error) {
                    escape_audit_error = audited.error();
                }
            }
            static_cast<void>(std::fprintf(
                stderr,
                "glove security: terminated sandbox after escape syscall '%s' (pid %d)\n",
                escape_event.detail.c_str(),
                static_cast<int>(escape_event.pid)
            ));
        },
        opts.stop_grace.value_or(glove::container::default_stop_grace)
    );
#if defined(__APPLE__)
    auto denial_audit =
        finish_denial_telemetry(denial_writer, denial_trace->get(), *denial_monitor);
#endif
    if (escape_audit_error) {
        return std::unexpected(std::string{"audit seccomp escape: "} + *escape_audit_error);
    }
    if (!exit_code) {
        return std::unexpected(exit_code.error());
    }
    if (auto audited = record(
            *sink,
            glove::audit::action::agent_exit,
            std::to_string(*exit_code),
            *exit_code == 0 ? glove::mcp::tool_call_status::ok
                            : glove::mcp::tool_call_status::execution_error
        );
        !audited) {
        return std::unexpected(std::string{"audit exit: "} + audited.error());
    }
#if defined(__APPLE__)
    if (!denial_audit) {
        return std::unexpected(denial_audit.error());
    }
#endif
    return *exit_code;
}

} // namespace glove::run
