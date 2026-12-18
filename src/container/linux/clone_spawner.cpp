// Linux container spawner. A clone3 child creates its own:
//
//   - user   namespace (CLONE_NEWUSER) — rootless; the contained agent runs
//     as fake-root in its own UID space, mapped from the calling user.
//   - mount  namespace (CLONE_NEWNS)  — an allowlisted rootfs followed by
//     pivot_root; host paths not explicitly bound do not exist there.
//   - pid    namespace (CLONE_NEWPID) — agent runs as PID 1 in its own
//     process tree; cannot see or signal host processes.
//   - net    namespace (CLONE_NEWNET) — only loopback is available; no
//     route to the host's network adapters.
//   - ipc    namespace (CLONE_NEWIPC) — own SysV / POSIX IPC keyspace.
//   - uts    namespace (CLONE_NEWUTS) — own hostname / domainname.
//
// A seccomp deny list is installed after setup and before exec. The public
// Mandatory resource profiles are rejected until every declared limit and an
// observable receipt are enforced by this backend.

#include "glove/container/profile.hpp"
#include "glove/container/spawner.hpp"
#include "glove/mcp/transport.hpp"

#include "linux_egress_bridge.hpp"
#include "linux_managed_session.hpp"
#include "output_pump.hpp"
#include "seccomp_monitor.hpp"
#include "signal_mailbox.hpp"

#include <fcntl.h>
#include <linux/capability.h>
#if __has_include(<linux/landlock.h>)
#    include <linux/landlock.h>
#    define GLOVE_HAS_LANDLOCK_UAPI 1
#endif
#include <linux/mount.h>
#include <sched.h>
#include <seccomp.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <expected>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace glove::container {

namespace {

// kernel uapi struct clone_args (linux/sched.h); declared inline to avoid
// the standard header conflict between <sched.h> and <linux/sched.h>.
struct clone_args_v3 {
    std::uint64_t flags;
    std::uint64_t pidfd;
    std::uint64_t child_tid;
    std::uint64_t parent_tid;
    std::uint64_t exit_signal;
    std::uint64_t stack;
    std::uint64_t stack_size;
    std::uint64_t tls;
    std::uint64_t set_tid;
    std::uint64_t set_tid_size;
    std::uint64_t cgroup;
};

auto sys_clone3(clone_args_v3* args, std::size_t size) -> long {
    return ::syscall(SYS_clone3, args, size);
}

// mount_setattr(2) uapi (linux/mount.h), declared inline to avoid the header
// clash between <sys/mount.h> and <linux/mount.h>. Used to flip a whole bound
// subtree read-only in one call (kernel >= 5.12).
#ifndef AT_RECURSIVE
#    define AT_RECURSIVE 0x8000
#endif
struct mount_attr_v {
    std::uint64_t attr_set;
    std::uint64_t attr_clr;
    std::uint64_t propagation;
    std::uint64_t userns_fd;
};

constexpr std::uint64_t glove_mount_attr_rdonly = 0x00000001ULL;
constexpr std::uint64_t glove_mount_attr_nosuid = 0x00000002ULL;
constexpr std::uint64_t glove_mount_attr_nodev = 0x00000004ULL;
constexpr unsigned int glove_move_mount_empty_path = 0x00000004U;

#if defined(CLONE_INTO_CGROUP)
constexpr std::uint64_t glove_clone_into_cgroup = CLONE_INTO_CGROUP;
#else
constexpr std::uint64_t glove_clone_into_cgroup = 0x200000000ULL;
#endif

struct child_stdio_capture {
    int stdout_read_close = -1;
    int stdout_write = -1;
    int stderr_read_close = -1;
    int stderr_write = -1;
    int terminal_master_close = -1;
    int terminal_slave = -1;
};

struct launched_sandbox_child {
    ::pid_t pid = -1;
    std::unique_ptr<detail::output_pump> output;
    std::unique_ptr<linux_detail::host_egress_bridge> egress;
    std::unique_ptr<linux_detail::seccomp_escape_monitor> seccomp_monitor;
};

struct launched_pty_child {
    ::pid_t pid = -1;
    std::unique_ptr<linux_detail::pty_session_channel> terminal;
    std::unique_ptr<linux_detail::host_egress_bridge> egress;
    std::unique_ptr<linux_detail::seccomp_escape_monitor> seccomp_monitor;
};

class owned_fd {
public:
    explicit owned_fd(int descriptor = -1) noexcept : descriptor_{descriptor} {}

    owned_fd(const owned_fd&) = delete;
    auto operator=(const owned_fd&) -> owned_fd& = delete;

    owned_fd(owned_fd&& other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}

    auto operator=(owned_fd&& other) noexcept -> owned_fd& {
        if (this != &other) {
            close();
            descriptor_ = std::exchange(other.descriptor_, -1);
        }
        return *this;
    }

    ~owned_fd() { close(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }

private:
    void close() noexcept {
        if (descriptor_ >= 0) {
            ::close(descriptor_);
            descriptor_ = -1;
        }
    }

    int descriptor_ = -1;
};

auto errno_message(int error) -> std::string {
    return std::error_code{error, std::generic_category()}.message();
}

auto install_child_output_capture(const child_stdio_capture& capture)
    -> std::expected<void, std::string> {
    const std::array descriptors = {
        capture.stdout_read_close,
        capture.stdout_write,
        capture.stderr_read_close,
        capture.stderr_write,
    };
    const bool requested = std::ranges::any_of(descriptors, [](int fd) { return fd >= 0; });
    const bool terminal_requested =
        capture.terminal_master_close >= 0 || capture.terminal_slave >= 0;
    if (requested && terminal_requested) {
        return std::unexpected(std::string{"conflicting child output capture"});
    }
    if (terminal_requested) {
        if (capture.terminal_master_close < 0 || capture.terminal_slave < 0) {
            return std::unexpected(std::string{"incomplete PTY capture"});
        }
        ::close(capture.terminal_master_close);
        if (::setsid() < 0) {
            return std::unexpected(std::string{"setsid PTY child: "} + errno_message(errno));
        }
        if (::ioctl(capture.terminal_slave, TIOCSCTTY, 0) < 0) {
            return std::unexpected(
                std::string{"set PTY controlling terminal: "} + errno_message(errno)
            );
        }
        for (const int descriptor : {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO}) {
            if (::dup2(capture.terminal_slave, descriptor) < 0) {
                return std::unexpected(std::string{"dup2 PTY stdio: "} + errno_message(errno));
            }
        }
        if (capture.terminal_slave > STDERR_FILENO) {
            ::close(capture.terminal_slave);
        }
        return {};
    }
    if (!requested) {
        return {};
    }
    if (std::ranges::any_of(descriptors, [](int fd) { return fd < 0; })) {
        return std::unexpected(std::string{"incomplete output capture"});
    }
    if (::dup2(capture.stdout_write, STDOUT_FILENO) < 0) {
        return std::unexpected(std::string{"dup2 stdout: "} + errno_message(errno));
    }
    if (::dup2(capture.stderr_write, STDERR_FILENO) < 0) {
        return std::unexpected(std::string{"dup2 stderr: "} + errno_message(errno));
    }
    for (const int fd : descriptors) {
        ::close(fd);
    }
    return {};
}

auto sys_mount_setattr(const char* path, unsigned int flags, mount_attr_v* attr) -> long {
    return ::syscall(SYS_mount_setattr, AT_FDCWD, path, flags, attr, sizeof(*attr));
}

class pipe_transport final : public glove::mcp::transport {
public:
    pipe_transport(int write_fd, std::unique_ptr<detail::output_pump> output)
        : write_fd_{write_fd}, output_{std::move(output)} {}

    pipe_transport(const pipe_transport&) = delete;
    pipe_transport& operator=(const pipe_transport&) = delete;
    pipe_transport(pipe_transport&&) = delete;
    pipe_transport& operator=(pipe_transport&&) = delete;

    ~pipe_transport() override {
        if (write_fd_ >= 0) {
            ::close(write_fd_);
        }
        output_->stop();
    }

    auto send(std::string_view frame) -> std::expected<void, std::string> override {
        if (frame.find('\n') != std::string_view::npos ||
            frame.find('\r') != std::string_view::npos) {
            return std::unexpected(std::string{"frame contains a line delimiter"});
        }
        std::string line;
        line.reserve(frame.size() + 1);
        line.append(frame);
        line.push_back('\n');
        const char* cursor = line.data();
        std::size_t remaining = line.size();
        while (remaining > 0) {
            ::ssize_t written = ::write(write_fd_, cursor, remaining);
            if (written < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(std::string{"write: "} + std::strerror(errno));
            }
            cursor += written;
            remaining -= static_cast<std::size_t>(written);
        }
        return {};
    }

    auto recv() -> std::expected<std::string, std::string> override {
        return output_->recv_frame();
    }

private:
    int write_fd_;
    std::unique_ptr<detail::output_pump> output_;
};

class linux_agent_handle final : public agent_handle {
public:
    linux_agent_handle(
        ::pid_t pid,
        std::unique_ptr<pipe_transport> t,
        std::unique_ptr<linux_detail::host_egress_bridge> egress,
        std::unique_ptr<linux_detail::seccomp_escape_monitor> seccomp_monitor
    )
        : pid_{pid},
          transport_{std::move(t)},
          egress_{std::move(egress)},
          seccomp_monitor_{std::move(seccomp_monitor)} {}

    ~linux_agent_handle() override {
        transport_.reset();
        if (!waited_) {
            (void)wait();
        }
    }

    auto transport() -> glove::mcp::transport& override { return *transport_; }

    auto wait() -> std::expected<int, std::string> override {
        if (waited_) {
            return cached_code_;
        }
        int status = 0;
        for (int spins = 0; spins < 50; ++spins) {
            ::pid_t r = ::waitpid(pid_, &status, WNOHANG);
            if (r == pid_) {
                waited_ = true;
                cached_code_ = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
                return cached_code_;
            }
            if (r < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(std::string{"waitpid: "} + std::strerror(errno));
            }
            ::usleep(10 * 1000);
        }
        (void)::kill(pid_, SIGTERM);
        for (int spins = 0; spins < 50; ++spins) {
            ::pid_t r = ::waitpid(pid_, &status, WNOHANG);
            if (r == pid_) {
                waited_ = true;
                cached_code_ = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
                return cached_code_;
            }
            if (r < 0 && errno != EINTR) {
                return std::unexpected(std::string{"waitpid: "} + std::strerror(errno));
            }
            ::usleep(10 * 1000);
        }
        (void)::kill(pid_, SIGKILL);
        while (::waitpid(pid_, &status, 0) < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::unexpected(std::string{"waitpid: "} + std::strerror(errno));
        }
        waited_ = true;
        cached_code_ = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        return cached_code_;
    }

    [[nodiscard]] auto resource_receipt() const
        -> std::expected<resource_enforcement_receipt, std::string> override {
        return std::unexpected(std::string{"resource enforcement receipt unavailable"});
    }

private:
    ::pid_t pid_;
    std::unique_ptr<pipe_transport> transport_;
    std::unique_ptr<linux_detail::host_egress_bridge> egress_;
    std::unique_ptr<linux_detail::seccomp_escape_monitor> seccomp_monitor_;
    bool waited_ = false;
    int cached_code_ = -1;
};

void close_fd(int& fd) noexcept {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

void close_pipe_pair(int (&fds)[2]) noexcept {
    close_fd(fds[0]);
    close_fd(fds[1]);
}

auto install_inherited_streams(std::span<const linux_detail::inherited_stream_descriptor> streams)
    -> std::expected<void, std::string> {
    if (streams.empty()) {
        return {};
    }
    const int temporary_min = streams.back().child_fd + 1;
    std::vector<owned_fd> temporary;
    temporary.reserve(streams.size());
    for (const auto& stream : streams) {
        const int duplicate = ::fcntl(stream.descriptor_fd, F_DUPFD_CLOEXEC, temporary_min);
        if (duplicate < 0) {
            return std::unexpected(
                std::string{"duplicate inherited stream: "} + errno_message(errno)
            );
        }
        temporary.emplace_back(duplicate);
    }
    for (std::size_t index = 0; index < streams.size(); ++index) {
        if (::dup3(temporary[index].get(), streams[index].child_fd, 0) < 0) {
            return std::unexpected(
                std::string{"install inherited stream: "} + errno_message(errno)
            );
        }
    }
    return {};
}

void close_except_inherited(
    std::span<const linux_detail::inherited_stream_descriptor> streams
) noexcept {
    const long configured_maximum = ::sysconf(_SC_OPEN_MAX);
    const unsigned int maximum = configured_maximum > STDERR_FILENO + 1
                                     ? static_cast<unsigned int>(configured_maximum - 1)
                                     : 65'535U;
    const auto close_interval = [maximum](unsigned int first, unsigned int last) {
        if (first > last) {
            return;
        }
#if defined(SYS_close_range)
        if (::syscall(SYS_close_range, first, last, 0) == 0) {
            return;
        }
#endif
        const auto bounded_last = std::min(last, maximum);
        for (unsigned int descriptor = first; descriptor <= bounded_last; ++descriptor) {
            static_cast<void>(::close(static_cast<int>(descriptor)));
        }
    };

    unsigned int first = STDERR_FILENO + 1U;
    for (const auto& stream : streams) {
        const auto preserved = static_cast<unsigned int>(stream.child_fd);
        close_interval(first, preserved - 1U);
        first = preserved + 1U;
    }
    close_interval(first, ~0U);
}

// Write `value` to the file at `path`, returning false on failure. Used for
// the user-namespace uid_map/gid_map dance.
auto write_file(const char* path, std::string_view value) -> bool {
    int fd = ::open(path, O_WRONLY | O_CLOEXEC); // NOLINT
    if (fd < 0) {
        return false;
    }
    bool ok = true;
    std::size_t off = 0;
    while (off < value.size()) {
        ::ssize_t n = ::write(fd, value.data() + off, value.size() - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        off += static_cast<std::size_t>(n);
    }
    ::close(fd);
    return ok;
}

// CLONE_INTO_CGROUP plus a new child user namespace prevents a mapped-root
// supervisor from authoring the child's nested uid_map on supported kernels.
// In that composition the child remains blocked on its private sync pipe while
// the parent maps it and attaches it to the sealed session cgroup; the release
// byte is sent only after attachment and the durable start gate succeed.
auto current_user_namespace_has_full_identity_map() -> std::expected<bool, std::string> {
    int descriptor = ::open("/proc/self/uid_map", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected(std::string{"open /proc/self/uid_map: "} + std::strerror(errno));
    }
    std::array<char, 256> content{};
    std::size_t size = 0;
    while (size < content.size()) {
        const auto count = ::read(descriptor, content.data() + size, content.size() - size);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            const int saved = errno;
            ::close(descriptor);
            return std::unexpected(std::string{"read /proc/self/uid_map: "} + std::strerror(saved));
        }
        if (count == 0) {
            break;
        }
        size += static_cast<std::size_t>(count);
    }
    ::close(descriptor);
    if (size == 0 || size == content.size()) {
        return std::unexpected(std::string{"invalid /proc/self/uid_map"});
    }
    const std::string_view mapping{content.data(), size};
    std::size_t offset = 0;
    const auto parse_unsigned = [&]() -> std::optional<unsigned long long> {
        while (offset < mapping.size()) {
            const char value = mapping[offset];
            if (value != ' ' && value != '\t' && value != '\r' && value != '\n') {
                break;
            }
            ++offset;
        }
        unsigned long long parsed = 0;
        const auto result =
            std::from_chars(mapping.data() + offset, mapping.data() + mapping.size(), parsed, 10);
        if (result.ec != std::errc{} || result.ptr == mapping.data() + offset) {
            return std::nullopt;
        }
        offset = static_cast<std::size_t>(result.ptr - mapping.data());
        return parsed;
    };
    const auto inside = parse_unsigned();
    const auto outside = parse_unsigned();
    const auto length = parse_unsigned();
    if (!inside || !outside || !length) {
        return std::unexpected(std::string{"invalid /proc/self/uid_map"});
    }
    while (offset < mapping.size()) {
        const char value = mapping[offset];
        if (value != ' ' && value != '\t' && value != '\r' && value != '\n') {
            return false;
        }
        ++offset;
    }
    return *inside == 0 && *outside == 0 && *length == 0xffff'ffffULL;
}

auto setup_uid_map(::pid_t child) -> std::expected<void, std::string> {
    const auto host_uid = ::getuid();
    const auto host_gid = ::getgid();

    char buf[64];

    std::snprintf(buf, sizeof(buf), "/proc/%d/uid_map", child);
    std::string uid_line = "0 ";
    uid_line.append(std::to_string(host_uid));
    uid_line.append(" 1\n");
    if (!write_file(buf, uid_line)) {
        return std::unexpected(std::string{"write uid_map: "} + std::strerror(errno));
    }

    // Modern kernels disallow gid_map writes unless setgroups is denied
    // first. This is the only safe path for unprivileged user namespaces.
    std::snprintf(buf, sizeof(buf), "/proc/%d/setgroups", child);
    if (!write_file(buf, "deny\n")) {
        // Older kernels may not have this file; tolerate ENOENT only.
        if (errno != ENOENT) {
            return std::unexpected(std::string{"write setgroups: "} + std::strerror(errno));
        }
    }

    std::snprintf(buf, sizeof(buf), "/proc/%d/gid_map", child);
    std::string gid_line = "0 ";
    gid_line.append(std::to_string(host_gid));
    gid_line.append(" 1\n");
    if (!write_file(buf, gid_line)) {
        return std::unexpected(std::string{"write gid_map: "} + std::strerror(errno));
    }
    return {};
}

auto make_mount_target(const std::string& target, const struct ::stat& source_stat)
    -> std::expected<void, std::string> {
    std::error_code ec;
    if (S_ISDIR(source_stat.st_mode)) {
        std::filesystem::create_directories(target, ec);
    } else {
        std::filesystem::create_directories(std::filesystem::path{target}.parent_path(), ec);
        if (!ec) {
            const int fd = ::open(target.c_str(), O_CREAT | O_RDONLY | O_CLOEXEC, 0600);
            if (fd < 0) {
                ec = std::error_code{errno, std::generic_category()};
            } else {
                ::close(fd);
            }
        }
    }
    if (ec) {
        return std::unexpected(
            std::string{"create mount target '"} + target + "': " + ec.message()
        );
    }
    return {};
}

constexpr std::array<const char*, 6> allowed_sandbox_device_nodes{
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
};

auto is_allowed_sandbox_device_node(std::string_view path) noexcept -> bool {
    return std::ranges::any_of(allowed_sandbox_device_nodes, [path](const char* allowed) {
        return path == allowed;
    });
}

auto open_bind_source_fd(const std::string& source, bool allow_symlinks) -> owned_fd {
    if (allow_symlinks) {
        return owned_fd{::open(source.c_str(), O_PATH | O_CLOEXEC)}; // NOLINT
    }
    if (source.empty() || source.front() != '/') {
        errno = EINVAL;
        return owned_fd{-1};
    }
    owned_fd current{::open("/", O_PATH | O_CLOEXEC | O_DIRECTORY)}; // NOLINT
    if (current.get() < 0) {
        return current;
    }
    std::string_view remaining{source};
    while (!remaining.empty()) {
        while (!remaining.empty() && remaining.front() == '/') {
            remaining.remove_prefix(1);
        }
        if (remaining.empty()) {
            break;
        }
        const auto slash = remaining.find('/');
        const std::string segment{remaining.substr(0, slash)};
        if (segment == "." || segment == "..") {
            errno = EINVAL;
            return owned_fd{-1};
        }
        const int next =
            ::openat(current.get(), segment.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW); // NOLINT
        if (next < 0) {
            return owned_fd{-1};
        }
        current = owned_fd{next};
        if (slash == std::string_view::npos) {
            break;
        }
        remaining.remove_prefix(slash + 1);
    }
    return current;
}

auto bind_path_impl(
    const std::string& new_root, std::string_view source, bool writable, bool ignore_missing
) -> std::expected<void, std::string> {
    struct ::stat source_stat{};

    const std::string source_string{source};
    // Built-in static runtime paths (e.g. /bin, /lib) may be merged-/usr symlinks;
    // user profile grants and resolved executables are canonicalized and must not
    // traverse any symlink after validation.
    const owned_fd source_fd = open_bind_source_fd(source_string, ignore_missing);
    if (source_fd.get() < 0) {
        if (ignore_missing && errno == ENOENT) {
            return {};
        }
        return std::unexpected(
            std::string{"open bind source '"} + source_string + "': " + std::strerror(errno)
        );
    }
    if (::fstat(source_fd.get(), &source_stat) < 0) {
        return std::unexpected(
            std::string{"stat bind source '"} + source_string + "': " + std::strerror(errno)
        );
    }
    if (S_ISLNK(source_stat.st_mode)) {
        return std::unexpected(std::string{"refusing symlink bind source '"} + source_string + "'");
    }
    const bool safe_char_device =
        S_ISCHR(source_stat.st_mode) && is_allowed_sandbox_device_node(source_string);
    if ((S_ISCHR(source_stat.st_mode) || S_ISBLK(source_stat.st_mode)) && !safe_char_device) {
        return std::unexpected(
            std::string{"device node grant not permitted for '"} + source_string + "'"
        );
    }
    const std::string target = new_root + source_string;
    if (auto made = make_mount_target(target, source_stat); !made) {
        return made;
    }
    const std::string proc_fd_source = "/proc/self/fd/" + std::to_string(source_fd.get());
    const unsigned long flags = MS_BIND | (S_ISDIR(source_stat.st_mode) ? MS_REC : 0UL);
    if (::mount(proc_fd_source.c_str(), target.c_str(), nullptr, flags, nullptr) < 0) {
        return std::unexpected(
            std::string{"bind '"} + source_string + "': " + std::strerror(errno)
        );
    }
    struct ::stat target_stat{};
    if (::stat(target.c_str(), &target_stat) < 0 || target_stat.st_dev != source_stat.st_dev ||
        target_stat.st_ino != source_stat.st_ino) {
        return std::unexpected(std::string{"bind identity mismatch for '"} + source_string + "'");
    }
    mount_attr_v attributes{};
    attributes.attr_set = glove_mount_attr_nosuid;
    if (!writable) {
        attributes.attr_set |= glove_mount_attr_rdonly;
    }
    if (!safe_char_device) {
        attributes.attr_set |= glove_mount_attr_nodev;
    }
    const unsigned int attribute_flags = S_ISDIR(source_stat.st_mode) ? AT_RECURSIVE : 0U;
    if (sys_mount_setattr(target.c_str(), attribute_flags, &attributes) < 0) {
        return std::unexpected(
            std::string{"harden bind mount '"} + source_string + "': " + std::strerror(errno)
        );
    }
    return {};
}

auto bind_program_descriptor(
    const std::string& new_root, std::string_view target_path, int descriptor
) -> std::expected<void, std::string> {
    struct ::stat source_status{};

    if (descriptor < 0 || ::fstat(descriptor, &source_status) < 0 ||
        !S_ISREG(source_status.st_mode)) {
        return std::unexpected(std::string{"invalid managed executable descriptor"});
    }
    const std::string target = new_root + std::string{target_path};
    if (auto made = make_mount_target(target, source_status); !made) {
        return made;
    }
    // Linux has no typed libc wrapper for move_mount(2).
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
    if (::syscall(
            SYS_move_mount, descriptor, "", AT_FDCWD, target.c_str(), glove_move_mount_empty_path
        ) < 0) {
        return std::unexpected(
            std::string{"move managed executable descriptor: "} + errno_message(errno)
        );
    }
    mount_attr_v attributes{};
    attributes.attr_set = glove_mount_attr_rdonly;
    if (sys_mount_setattr(target.c_str(), 0, &attributes) < 0) {
        return std::unexpected(
            std::string{"make managed executable read-only: "} + errno_message(errno)
        );
    }

    struct ::stat target_status{};

    if (::stat(target.c_str(), &target_status) < 0 ||
        target_status.st_dev != source_status.st_dev ||
        target_status.st_ino != source_status.st_ino) {
        return std::unexpected(std::string{"managed executable identity mismatch after bind"});
    }
    return {};
}

auto bind_session_mount(
    const std::string& new_root, const supervisor::linux_detail::session_mount& mount
) -> std::expected<void, std::string> {
    if (mount.descriptor_fd < 0) {
        return std::unexpected(std::string{"session mount descriptor is closed"});
    }

    struct ::stat source_status{};

    if (::fstat(mount.descriptor_fd, &source_status) < 0) {
        return std::unexpected(
            std::string{"inspect session mount descriptor: "} + errno_message(errno)
        );
    }
    const bool source_is_directory = S_ISDIR(source_status.st_mode);
    if ((!source_is_directory && !S_ISREG(source_status.st_mode)) ||
        source_is_directory != mount.directory) {
        return std::unexpected(std::string{"session mount descriptor type mismatch"});
    }
    const std::string target = new_root + mount.target_path;
    if (auto made = make_mount_target(target, source_status); !made) {
        return made;
    }
    // Linux has no typed libc wrapper for move_mount(2).
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
    if (::syscall(
            SYS_move_mount,
            mount.descriptor_fd,
            "",
            AT_FDCWD,
            target.c_str(),
            glove_move_mount_empty_path
        ) < 0) {
        const int saved = errno;
        ::close(mount.descriptor_fd);
        return std::unexpected(
            std::string{"attach session mount '"} + mount.alias + "': " + errno_message(saved)
        );
    }
    ::close(mount.descriptor_fd);
    mount_attr_v attributes{};
    attributes.attr_set = glove_mount_attr_nosuid | glove_mount_attr_nodev;
    if (!mount.writable) {
        attributes.attr_set |= glove_mount_attr_rdonly;
    }
    const unsigned int flags = source_is_directory ? AT_RECURSIVE : 0U;
    if (sys_mount_setattr(target.c_str(), flags, &attributes) < 0) {
        return std::unexpected(
            std::string{"harden session mount '"} + mount.alias + "': " + errno_message(errno)
        );
    }

    struct ::stat target_status{};

    if (::stat(target.c_str(), &target_status) < 0 ||
        target_status.st_dev != source_status.st_dev ||
        target_status.st_ino != source_status.st_ino) {
        return std::unexpected(std::string{"session mount identity mismatch after bind"});
    }
    return {};
}

auto bind_path(const std::string& new_root, std::string_view source, bool writable)
    -> std::expected<void, std::string> {
    return bind_path_impl(new_root, source, writable, false);
}

auto bind_if_present(const std::string& new_root, std::string_view source)
    -> std::expected<void, std::string> {
    return bind_path_impl(new_root, source, false, true);
}

// Construct an empty root and add only immutable runtime paths, the selected
// executable, and explicit profile grants. The host root is never recursively
// bound, so unrelated repositories, homes, and secret stores do not exist in
// the agent's mount namespace.
auto build_rootfs(
    const std::string& new_root,
    const profile& prof,
    std::string_view agent_program,
    std::span<const supervisor::linux_detail::session_mount> session_mounts,
    int agent_program_fd
) -> std::expected<void, std::string> {
    constexpr const char* runtime_paths[] = {
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/lib",
        "/usr/lib64",
        "/lib",
        "/lib64",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/nsswitch.conf",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/dev/null",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
    };
    for (const auto* runtime : runtime_paths) {
        if (auto bound = bind_if_present(new_root, runtime); !bound) {
            return bound;
        }
    }
    for (const auto* directory : {"/proc", "/tmp", "/var", "/var/tmp"}) {
        std::error_code ec;
        std::filesystem::create_directories(new_root + directory, ec);
        if (ec) {
            return std::unexpected(
                std::string{"create private mount point "} + directory + ": " + ec.message()
            );
        }
    }
    const std::string proc = new_root + "/proc";
    if (::mount("proc", proc.c_str(), "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr) < 0) {
        return std::unexpected(std::string{"mount /proc: "} + std::strerror(errno));
    }
    if (session_mounts.empty()) {
        for (const auto* directory : {"/tmp", "/var/tmp"}) {
            const std::string target = new_root + directory;
            if (::mount("tmpfs", target.c_str(), "tmpfs", MS_NOSUID | MS_NODEV, "size=512M") < 0) {
                return std::unexpected(
                    std::string{"mount private "} + directory + ": " + std::strerror(errno)
                );
            }
        }
    }
    // Explicit grants are layered after private /tmp and /var/tmp so a
    // selected file beneath either path remains visible instead of being
    // hidden by the tmpfs mount.
    for (const auto& rule : prof.runtime_filesystem) {
        if (auto bound = bind_path(new_root, rule.path, false); !bound) {
            return bound;
        }
    }
    // Runtime/package closures may contain the executable. Bind the exact
    // descriptor last so a broader read-only closure cannot replace the
    // identity committed by the managed launch binding.
    auto program_bound = agent_program_fd >= 0
                             ? bind_program_descriptor(new_root, agent_program, agent_program_fd)
                             : bind_path(new_root, agent_program, false);
    if (!program_bound) {
        return program_bound;
    }
    for (const auto& rule : prof.filesystem) {
        if (auto bound = bind_path(new_root, rule.path, rule.writable); !bound) {
            return bound;
        }
    }
    for (const auto& mount : session_mounts) {
        if (auto bound = bind_session_mount(new_root, mount); !bound) {
            return bound;
        }
    }
    mount_attr_v root_attributes{};
    root_attributes.attr_set = glove_mount_attr_rdonly;
    if (sys_mount_setattr(new_root.c_str(), 0, &root_attributes) < 0) {
        return std::unexpected(std::string{"make root read-only: "} + std::strerror(errno));
    }
    return {};
}

auto resolve_program(const profile& prof, std::string_view program)
    -> std::expected<std::string, std::string> {
    std::vector<std::filesystem::path> candidates;
    if (program.find('/') != std::string_view::npos) {
        candidates.emplace_back(program);
    } else {
        std::string path = "/usr/bin:/bin:/usr/sbin:/sbin";
        for (const auto& entry : prof.environment) {
            if (entry.starts_with("PATH=")) {
                path = entry.substr(5);
                break;
            }
        }
        std::string_view remaining{path};
        while (true) {
            const auto colon = remaining.find(':');
            const auto part = remaining.substr(0, colon);
            if (!part.empty()) {
                candidates.emplace_back(std::filesystem::path{part} / program);
            }
            if (colon == std::string_view::npos) {
                break;
            }
            remaining.remove_prefix(colon + 1);
        }
    }
    for (const auto& candidate : candidates) {
        if (::access(candidate.c_str(), X_OK) != 0) {
            continue;
        }
        std::error_code ec;
        auto canonical = std::filesystem::canonical(candidate, ec);
        if (!ec) {
            return canonical.string();
        }
    }
    return std::unexpected(std::string{"cannot resolve executable: "} + std::string{program});
}

// Stack-allocated list of host-loopback ports bridged into CLONE_NEWNET
// (optional proxy or credential bridge port plus validated service_ports).
// Fixed-capacity so child paths after clone3() never touch the heap.
struct bridged_port_list {
    std::array<std::uint16_t, linux_detail::max_bridged_loopback_ports> ports{};
    std::size_t count = 0;

    [[nodiscard]] auto empty() const noexcept -> bool { return count == 0; }

    [[nodiscard]] auto span() const noexcept -> std::span<const std::uint16_t> {
        return {ports.data(), count};
    }

    void push_unique(std::uint16_t port) noexcept {
        if (port == 0 || count >= ports.size()) {
            return;
        }
        for (std::size_t i = 0; i < count; ++i) {
            if (ports[i] == port) {
                return;
            }
        }
        ports[count++] = port;
    }
};

auto bridged_loopback_ports(const profile& prof) noexcept -> bridged_port_list {
    bridged_port_list out;
    if (prof.proxy) {
        out.push_unique(prof.proxy->port);
    } else if (prof.bridge_endpoint) {
        out.push_unique(prof.bridge_endpoint->port);
    }
    for (const std::uint16_t port : prof.service_ports) {
        out.push_unique(port);
    }
    return out;
}

auto install_environment(const profile& prof) -> std::expected<void, std::string> {
    if (::clearenv() != 0) {
        return std::unexpected(std::string{"clearenv: "} + std::strerror(errno));
    }
    for (const auto& entry : prof.environment) {
        const auto equals = entry.find('=');
        const std::string name = entry.substr(0, equals);
        if (::setenv(name.c_str(), entry.c_str() + equals + 1, 1) != 0) {
            return std::unexpected(std::string{"setenv "} + name + ": " + std::strerror(errno));
        }
    }
    const auto& home_dir = prof.managed_home_dir ? prof.managed_home_dir : prof.home_dir;
    if (home_dir && ::setenv("HOME", home_dir->c_str(), 1) != 0) {
        return std::unexpected(std::string{"setenv HOME: "} + std::strerror(errno));
    }
    if (prof.temp_dir && ::setenv("TMPDIR", prof.temp_dir->c_str(), 1) != 0) {
        return std::unexpected(std::string{"setenv TMPDIR: "} + std::strerror(errno));
    }
    if (::setenv("GLOVE_SANDBOXED", "1", 1) != 0) {
        return std::unexpected(std::string{"setenv GLOVE_SANDBOXED: "} + std::strerror(errno));
    }
    if (prof.proxy) {
        for (const char* name :
             {"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY"}) {
            if (::setenv(name, prof.proxy->url.c_str(), 1) != 0) {
                return std::unexpected(std::string{"setenv "} + name + ": " + std::strerror(errno));
            }
        }
        // Node.js 22.18+ / 24+ / 26+ built-in `fetch` (undici) honors
        // HTTPS_PROXY when NODE_USE_ENV_PROXY=1 is set. This is safely
        // ignored by non-Node programs and older runtimes.
        if (::setenv("NODE_USE_ENV_PROXY", "1", 1) != 0) {
            return std::unexpected(
                std::string{"setenv NODE_USE_ENV_PROXY: "} + std::strerror(errno)
            );
        }
        if (!prof.service_ports.empty()) {
            for (const char* name : {"NO_PROXY", "no_proxy"}) {
                if (::setenv(name, "127.0.0.1,localhost", 0) != 0) {
                    return std::unexpected(
                        std::string{"setenv "} + name + ": " + std::strerror(errno)
                    );
                }
            }
        }
    }
    return {};
}

auto restrict_inherited_socket_inspection(
    scmp_filter_ctx context,
    std::span<const linux_detail::inherited_stream_descriptor> inherited_streams
) -> std::expected<void, std::string> {
    for (std::size_t index = 0; index < inherited_streams.size(); ++index) {
        if (inherited_streams[index].child_fd != static_cast<int>(index + 3U)) {
            return std::unexpected(std::string{"invalid inherited stream seccomp range"});
        }
    }
    const auto deny = [&](int syscall) -> int {
        return ::seccomp_rule_add(context, SCMP_ACT_ERRNO(EPERM), syscall, 0);
    };
    if (inherited_streams.empty()) {
        for (int syscall : {SCMP_SYS(getsockname), SCMP_SYS(getsockopt)}) {
            if (const int result = deny(syscall); result != 0) {
                return std::unexpected(
                    std::string{"deny offline socket inspection: "} + std::strerror(-result)
                );
            }
        }
        return {};
    }

    const auto first = static_cast<scmp_datum_t>(inherited_streams.front().child_fd);
    const auto last = static_cast<scmp_datum_t>(inherited_streams.back().child_fd);
    const std::array outside_inherited{
        scmp_arg_cmp{.arg = 0, .op = SCMP_CMP_LT, .datum_a = first, .datum_b = 0},
        scmp_arg_cmp{.arg = 0, .op = SCMP_CMP_GT, .datum_a = last, .datum_b = 0},
    };
    for (int syscall : {SCMP_SYS(getsockname), SCMP_SYS(getsockopt)}) {
        for (const auto& comparison : outside_inherited) {
            if (const int result =
                    ::seccomp_rule_add(context, SCMP_ACT_ERRNO(EPERM), syscall, 1, comparison);
                result != 0) {
                return std::unexpected(
                    std::string{"restrict inherited socket inspection: "} + std::strerror(-result)
                );
            }
        }
    }
    const std::array unsupported_getsockopt{
        scmp_arg_cmp{
            .arg = 1,
            .op = SCMP_CMP_NE,
            .datum_a = static_cast<scmp_datum_t>(SOL_SOCKET),
            .datum_b = 0,
        },
        scmp_arg_cmp{
            .arg = 2,
            .op = SCMP_CMP_NE,
            .datum_a = static_cast<scmp_datum_t>(SO_TYPE),
            .datum_b = 0,
        },
    };
    for (const auto& comparison : unsupported_getsockopt) {
        if (const int result = ::seccomp_rule_add(
                context, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(getsockopt), 1, comparison
            );
            result != 0) {
            return std::unexpected(
                std::string{"restrict inherited socket type inspection: "} + std::strerror(-result)
            );
        }
    }
    return {};
}

// Install a seccomp-bpf filter that denies new-socket-creation syscalls and
// other namespace-mutating operations. Existing fds (our inherited stdio
// pipes) are unaffected — read/write still work.
//
// This is the v0.1 conservative cut: default ALLOW + deny list. The
// alternative — default DENY + minimal allow list — is the production
// configuration we'll layer on once we have evidence about which syscalls
// real agents need. Production-grade seccomp profiles must be data-driven;
// premature minimisation breaks debuggers, sanitizers, and language
// runtimes that grow new syscall use across releases.
auto setup_seccomp(
    bool proxy_enabled,
    bool allow_loopback_listen,
    std::span<const linux_detail::inherited_stream_descriptor> inherited_streams,
    profile::seccomp_escape_policy escape_policy,
    int* out_notify_fd
) -> std::expected<void, std::string> {
    if (out_notify_fd != nullptr) {
        *out_notify_fd = -1;
    }
    ::scmp_filter_ctx ctx = ::seccomp_init(SCMP_ACT_ALLOW);
    if (ctx == nullptr) {
        return std::unexpected(std::string{"seccomp_init failed"});
    }

    const std::uint32_t escape_action =
        escape_policy == profile::seccomp_escape_policy::terminate_container
            ? SCMP_ACT_NOTIFY
            : SCMP_ACT_ERRNO(EPERM);
    auto deny = [&](int syscall_nr) -> int {
        return ::seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), syscall_nr, 0);
    };
    auto trap_escape = [&](int syscall_nr) -> int {
        return ::seccomp_rule_add(ctx, escape_action, syscall_nr, 0);
    };

    // Network: deny bind/listen/accept unless private-loopback listening is
    // explicitly enabled inside CLONE_NEWNET. Seccomp cannot inspect the
    // sockaddr, so the capability is scoped by the namespace instead: a fresh
    // network namespace contains only `lo`, so any bind (including
    // INADDR_ANY) is reachable only from inside the sandbox. AF_INET6 and
    // other families stay denied by the socket-domain rule below. A local
    // AF_UNIX socketpair is safe inside the private IPC namespace and lets
    // runtimes use their signal helpers.
    if (!allow_loopback_listen) {
        const int always_denied_net_syscalls[] = {
            SCMP_SYS(bind),
            SCMP_SYS(listen),
            SCMP_SYS(accept),
            SCMP_SYS(accept4),
        };
        for (int sc : always_denied_net_syscalls) {
            if (int rc = deny(sc); rc != 0) {
                ::seccomp_release(ctx);
                return std::unexpected(std::string{"deny network syscall: "} + std::strerror(-rc));
            }
        }
    }
    if (!proxy_enabled && !allow_loopback_listen) {
        const int offline_net_syscalls[] = {
            SCMP_SYS(socket),
            SCMP_SYS(connect),
            SCMP_SYS(getpeername),
            SCMP_SYS(setsockopt),
        };
        for (int sc : offline_net_syscalls) {
            if (int rc = deny(sc); rc != 0) {
                ::seccomp_release(ctx);
                return std::unexpected(
                    std::string{"deny offline network syscall: "} + std::strerror(-rc)
                );
            }
        }

        if (auto restricted = restrict_inherited_socket_inspection(ctx, inherited_streams);
            !restricted) {
            ::seccomp_release(ctx);
            return std::unexpected(restricted.error());
        }
    } else {
        // The agent may create AF_INET stream sockets only inside its private
        // network namespace. That namespace has no external route and exposes
        // one private-loopback listener backed by the descriptor bridge.
        const scmp_arg_cmp unspecified_domain{
            .arg = 0,
            .op = SCMP_CMP_EQ,
            .datum_a = AF_UNSPEC,
            .datum_b = 0,
        };
        if (int rc = ::seccomp_rule_add(
                ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(socket), 1, unspecified_domain
            );
            rc != 0) {
            ::seccomp_release(ctx);
            return std::unexpected(
                std::string{"restrict proxy socket domain: "} + std::strerror(-rc)
            );
        }
        const scmp_arg_cmp unsupported_domain{
            .arg = 0,
            .op = SCMP_CMP_GT,
            .datum_a = AF_INET,
            .datum_b = 0,
        };
        if (int rc = ::seccomp_rule_add(
                ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(socket), 1, unsupported_domain
            );
            rc != 0) {
            ::seccomp_release(ctx);
            return std::unexpected(
                std::string{"restrict proxy socket family: "} + std::strerror(-rc)
            );
        }
    }
    const scmp_arg_cmp socketpair_domain{
        .arg = 0,
        .op = SCMP_CMP_NE,
        .datum_a = AF_UNIX,
        .datum_b = 0,
    };
    if (int rc = ::seccomp_rule_add(
            ctx, SCMP_ACT_ERRNO(EPERM), SCMP_SYS(socketpair), 1, socketpair_domain
        );
        rc != 0) {
        ::seccomp_release(ctx);
        return std::unexpected(std::string{"deny non-Unix socketpair: "} + std::strerror(-rc));
    }

    // Namespace + mount manipulation: an already-contained agent has no
    // legitimate need to set up its own namespaces or mount things.
    const int ns_syscalls[] = {
        SCMP_SYS(unshare),
        SCMP_SYS(setns),
        SCMP_SYS(mount),
        SCMP_SYS(umount2),
        SCMP_SYS(pivot_root),
        SCMP_SYS(chroot),
    };
    for (int sc : ns_syscalls) {
        if (int rc = trap_escape(sc); rc != 0) {
            ::seccomp_release(ctx);
            return std::unexpected(std::string{"trap ns syscall: "} + std::strerror(-rc));
        }
    }

    // Kernel-surface mutation: bpf, kexec, modules, audit, keyring.
    // Caught by seccomp_user_notif in default mode to kill the sandbox immediately.
    const int kernel_escape_syscalls[] = {
        SCMP_SYS(bpf),
        SCMP_SYS(kexec_load),
        SCMP_SYS(kexec_file_load),
        SCMP_SYS(init_module),
        SCMP_SYS(finit_module),
        SCMP_SYS(delete_module),
        SCMP_SYS(keyctl),
        SCMP_SYS(add_key),
        SCMP_SYS(request_key),
        SCMP_SYS(reboot),
        SCMP_SYS(swapon),
        SCMP_SYS(swapoff),
    };
    for (int sc : kernel_escape_syscalls) {
        if (int rc = trap_escape(sc); rc != 0) {
            ::seccomp_release(ctx);
            return std::unexpected(std::string{"trap kernel syscall: "} + std::strerror(-rc));
        }
    }

    // Cross-process memory/ptrace stay soft-denied (EPERM) so sanitizer/debug
    // probes in test harnesses never trigger false shutdowns, while blocking
    // ptrace/vm_readv/vm_writev unconditionally.
    const int soft_denied_process_syscalls[] = {
        SCMP_SYS(ptrace),
        SCMP_SYS(process_vm_readv),
        SCMP_SYS(process_vm_writev),
    };
    for (int sc : soft_denied_process_syscalls) {
        if (int rc = deny(sc); rc != 0) {
            ::seccomp_release(ctx);
            return std::unexpected(std::string{"deny process syscall: "} + std::strerror(-rc));
        }
    }

    // Escape-relevant surface: modern mount API, handle bypass, pidfd_getfd,
    // userfaultfd, fanotify_init, perf_event_open, kcmp, syslog, quotactl, acct.
    const int escape_surface_syscalls[] = {
        SCMP_SYS(fsopen),
        SCMP_SYS(fsconfig),
        SCMP_SYS(fsmount),
        SCMP_SYS(fspick),
        SCMP_SYS(move_mount),
        SCMP_SYS(open_tree),
        SCMP_SYS(mount_setattr),
        SCMP_SYS(open_by_handle_at),
        SCMP_SYS(name_to_handle_at),
        SCMP_SYS(pidfd_getfd),
        SCMP_SYS(userfaultfd),
        SCMP_SYS(fanotify_init),
        SCMP_SYS(perf_event_open),
        SCMP_SYS(kcmp),
        SCMP_SYS(syslog),
        SCMP_SYS(quotactl),
        SCMP_SYS(acct),
    };
    for (int sc : escape_surface_syscalls) {
        if (int rc = trap_escape(sc); rc != 0) {
            ::seccomp_release(ctx);
            return std::unexpected(
                std::string{"trap escape-surface syscall "} + std::to_string(sc) + ": " +
                std::strerror(-rc)
            );
        }
    }

    // Nested namespace creation via clone(CLONE_NEW*): unshare/setns are trapped
    // above, so also trap clone() when namespace flags are requested and return
    // ENOSYS for clone3() so libc falls back cleanly to clone().
    const std::uint64_t forbidden_clone_flags[] = {
        CLONE_NEWUSER,
        CLONE_NEWNS,
        CLONE_NEWNET,
        CLONE_NEWPID,
    };
    for (const std::uint64_t flag : forbidden_clone_flags) {
        const scmp_arg_cmp clone_ns_cmp{
            .arg = 0,
            .op = SCMP_CMP_MASKED_EQ,
            .datum_a = flag,
            .datum_b = flag,
        };
        if (int rc = ::seccomp_rule_add(ctx, escape_action, SCMP_SYS(clone), 1, clone_ns_cmp);
            rc != 0) {
            ::seccomp_release(ctx);
            return std::unexpected(std::string{"trap clone(CLONE_NEW*): "} + std::strerror(-rc));
        }
    }
#if defined(__NR_clone3)
    if (int rc = ::seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(clone3), 0); rc != 0) {
        ::seccomp_release(ctx);
        return std::unexpected(std::string{"fallback clone3 to clone: "} + std::strerror(-rc));
    }
#endif

    // io_uring is blocked (EPERM) to eliminate its large LPE surface while
    // allowing runtimes that benignly probe io_uring_setup to fall back to epoll.
    const int io_uring_syscalls[] = {
        SCMP_SYS(io_uring_setup),
        SCMP_SYS(io_uring_enter),
        SCMP_SYS(io_uring_register),
    };
    for (int sc : io_uring_syscalls) {
        if (int rc = deny(sc); rc != 0) {
            ::seccomp_release(ctx);
            return std::unexpected(std::string{"deny io_uring syscall: "} + std::strerror(-rc));
        }
    }

    // Terminal input injection: deny/trap TIOCSTI and TIOCLINUX ioctl requests.
    const scmp_arg_cmp tiocsti_cmp{
        .arg = 1,
        .op = SCMP_CMP_MASKED_EQ,
        .datum_a = 0xFFFFFFFFULL,
        .datum_b = static_cast<scmp_datum_t>(TIOCSTI),
    };
    if (int rc = ::seccomp_rule_add(ctx, escape_action, SCMP_SYS(ioctl), 1, tiocsti_cmp); rc != 0) {
        ::seccomp_release(ctx);
        return std::unexpected(std::string{"trap ioctl TIOCSTI: "} + std::strerror(-rc));
    }
#if defined(TIOCLINUX)
    const scmp_arg_cmp tioclinux_cmp{
        .arg = 1,
        .op = SCMP_CMP_MASKED_EQ,
        .datum_a = 0xFFFFFFFFULL,
        .datum_b = static_cast<scmp_datum_t>(TIOCLINUX),
    };
    if (int rc = ::seccomp_rule_add(ctx, escape_action, SCMP_SYS(ioctl), 1, tioclinux_cmp);
        rc != 0) {
        ::seccomp_release(ctx);
        return std::unexpected(std::string{"trap ioctl TIOCLINUX: "} + std::strerror(-rc));
    }
#endif

    if (int rc = ::seccomp_load(ctx); rc != 0) {
        ::seccomp_release(ctx);
        return std::unexpected(std::string{"seccomp_load: "} + std::strerror(-rc));
    }
    if (escape_policy == profile::seccomp_escape_policy::terminate_container &&
        out_notify_fd != nullptr) {
        const int raw_fd = ::seccomp_notify_fd(ctx);
        if (raw_fd < 0) {
            ::seccomp_release(ctx);
            return std::unexpected(std::string{"seccomp_notify_fd unavailable"});
        }
        const int dup_fd = ::fcntl(raw_fd, F_DUPFD_CLOEXEC, 3);
        if (dup_fd < 0) {
            const int saved = errno;
            ::seccomp_release(ctx);
            return std::unexpected(std::string{"dup seccomp notify fd: "} + std::strerror(saved));
        }
        *out_notify_fd = dup_fd;
    }
    ::seccomp_release(ctx);
    return {};
}

auto pivot_into(const std::string& new_root) -> std::expected<void, std::string> {
    // The `pivot_root(".", ".")` idiom (see pivot_root(2) NOTES): put_old ==
    // new_root, then detach the old root that ends up stacked on top of ".".
    // This needs no writable `.old` directory — essential now that new_root is
    // the real filesystem bound read-only.
    if (::chdir(new_root.c_str()) < 0) {
        return std::unexpected(std::string{"chdir new_root: "} + std::strerror(errno));
    }
    if (::syscall(SYS_pivot_root, ".", ".") < 0) {
        return std::unexpected(std::string{"pivot_root: "} + std::strerror(errno));
    }
    if (::umount2(".", MNT_DETACH) < 0) {
        return std::unexpected(std::string{"umount old root: "} + std::strerror(errno));
    }
    if (::chdir("/") < 0) {
        return std::unexpected(std::string{"chdir /: "} + std::strerror(errno));
    }
    return {};
}

auto drop_all_capabilities_and_no_new_privs() -> std::expected<void, std::string> {
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return std::unexpected(std::string{"prctl(PR_SET_NO_NEW_PRIVS): "} + std::strerror(errno));
    }
#ifdef PR_CAP_AMBIENT_CLEAR_ALL
    if (::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 && errno != EINVAL) {
        return std::unexpected(
            std::string{"prctl(PR_CAP_AMBIENT_CLEAR_ALL): "} + std::strerror(errno)
        );
    }
#endif
    for (unsigned long cap = 0; cap < 64UL; ++cap) {
        if (::prctl(PR_CAPBSET_READ, cap, 0, 0, 0) < 0) {
            if (errno == EINVAL) {
                break;
            }
            return std::unexpected(std::string{"prctl(PR_CAPBSET_READ): "} + std::strerror(errno));
        }
        if (::prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 && errno != EINVAL) {
            return std::unexpected(std::string{"prctl(PR_CAPBSET_DROP): "} + std::strerror(errno));
        }
    }
    ::__user_cap_header_struct cap_header{};
    cap_header.version = _LINUX_CAPABILITY_VERSION_3;
    cap_header.pid = 0;
    std::array<::__user_cap_data_struct, 2> cap_data{};
    if (::syscall(SYS_capset, &cap_header, cap_data.data()) != 0) {
        return std::unexpected(std::string{"capset(0): "} + std::strerror(errno));
    }
    return {};
}

auto setup_landlock(
    const profile& prof, std::span<const supervisor::linux_detail::session_mount> session_mounts
) -> std::expected<void, std::string> {
#if defined(GLOVE_HAS_LANDLOCK_UAPI) && defined(SYS_landlock_create_ruleset)
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return std::unexpected(std::string{"prctl(PR_SET_NO_NEW_PRIVS): "} + std::strerror(errno));
    }
    const long abi =
        ::syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            return {};
        }
        return std::unexpected(std::string{"landlock probe: "} + std::strerror(errno));
    }

    std::uint64_t handled_fs =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM;
#    ifdef LANDLOCK_ACCESS_FS_REFER
    if (abi >= 2) {
        handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    }
#    endif
#    ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 3) {
        handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
#    endif
#    ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    if (abi >= 5) {
        handled_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
#    endif

    std::uint64_t file_only_mask =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE;
#    ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    file_only_mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
#    endif
#    ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    file_only_mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
#    endif

    struct ::landlock_ruleset_attr ruleset_attr{};
    ruleset_attr.handled_access_fs = handled_fs;
#    if defined(LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET) && defined(LANDLOCK_SCOPE_SIGNAL)
    if (abi >= 6) {
        ruleset_attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
    }
#    endif
    const owned_fd ruleset_fd{static_cast<int>(
        ::syscall(SYS_landlock_create_ruleset, &ruleset_attr, sizeof(ruleset_attr), 0)
    )};
    if (ruleset_fd.get() < 0) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            return {};
        }
        return std::unexpected(std::string{"landlock_create_ruleset: "} + std::strerror(errno));
    }

    auto add_rule = [&](const char* path,
                        std::uint64_t access) -> std::expected<void, std::string> {
        const owned_fd target_fd{::open(path, O_PATH | O_CLOEXEC)}; // NOLINT
        if (target_fd.get() < 0) {
            if (errno == ENOENT) {
                return {};
            }
            return std::unexpected(
                std::string{"landlock open '"} + path + "': " + std::strerror(errno)
            );
        }
        struct ::stat st{};
        if (::fstat(target_fd.get(), &st) != 0) {
            return std::unexpected(
                std::string{"landlock fstat '"} + path + "': " + std::strerror(errno)
            );
        }
        std::uint64_t effective = access & handled_fs;
        if (!S_ISDIR(st.st_mode)) {
            effective &= file_only_mask;
        }
        if (effective == 0) {
            return {};
        }
        struct ::landlock_path_beneath_attr path_attr{};
        path_attr.allowed_access = effective;
        path_attr.parent_fd = target_fd.get();
        if (::syscall(
                SYS_landlock_add_rule, ruleset_fd.get(), LANDLOCK_RULE_PATH_BENEATH, &path_attr, 0
            ) != 0) {
            return std::unexpected(
                std::string{"landlock_add_rule '"} + path + "': " + std::strerror(errno)
            );
        }
        return {};
    };

    // Inside the pivoted minimal rootfs, `/` contains only allowlisted system
    // runtime binaries/libraries and explicit grants; cap `/` globally to
    // read + execute.
    constexpr std::uint64_t kReadExecAccess =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    if (auto r = add_rule("/", kReadExecAccess); !r) {
        return r;
    }

    std::uint64_t writable_fs = handled_fs;
#    ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    writable_fs &= ~static_cast<std::uint64_t>(LANDLOCK_ACCESS_FS_IOCTL_DEV);
#    endif
    if (session_mounts.empty()) {
        for (const auto* scratch : {"/tmp", "/var/tmp"}) {
            if (auto r = add_rule(scratch, writable_fs); !r) {
                return r;
            }
        }
    }
    for (const auto& rule : prof.filesystem) {
        if (rule.writable) {
            if (auto r = add_rule(rule.path.c_str(), writable_fs); !r) {
                return r;
            }
        }
    }
    if (prof.home_dir) {
        if (auto r = add_rule(prof.home_dir->c_str(), writable_fs); !r) {
            return r;
        }
    }
    if (prof.temp_dir) {
        if (auto r = add_rule(prof.temp_dir->c_str(), writable_fs); !r) {
            return r;
        }
    }
    for (const auto& mount : session_mounts) {
        if (mount.writable) {
            if (auto r = add_rule(mount.target_path.c_str(), writable_fs); !r) {
                return r;
            }
        }
    }

    std::uint64_t dev_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
#    ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    dev_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
#    endif
#    ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    dev_access |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
#    endif
    for (const auto* dev : allowed_sandbox_device_nodes) {
        if (auto r = add_rule(dev, dev_access); !r) {
            return r;
        }
    }

    if (::syscall(SYS_landlock_restrict_self, ruleset_fd.get(), 0) != 0) {
        return std::unexpected(std::string{"landlock_restrict_self: "} + std::strerror(errno));
    }
#else
    (void)prof;
    (void)session_mounts;
#endif
    return {};
}

auto install_child_containment_and_notify(
    const profile& prof,
    std::span<const linux_detail::inherited_stream_descriptor> inherited_streams,
    std::span<const supervisor::linux_detail::session_mount> session_mounts,
    int notify_channel_fd
) -> std::expected<void, std::string> {
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return std::unexpected(std::string{"prctl(PR_SET_NO_NEW_PRIVS): "} + std::strerror(errno));
    }
    int seccomp_notif_fd = -1;
    if (auto r = setup_seccomp(
            !bridged_loopback_ports(prof).empty(),
            prof.allow_loopback_listen,
            inherited_streams,
            prof.escape_policy,
            notify_channel_fd >= 0 ? &seccomp_notif_fd : nullptr
        );
        !r) {
        return r;
    }
    if (notify_channel_fd >= 0) {
        if (auto sent = linux_detail::send_seccomp_notify_fd_and_wait_ack(
                notify_channel_fd, seccomp_notif_fd
            );
            !sent) {
            close_fd(seccomp_notif_fd);
            return sent;
        }
        close_fd(seccomp_notif_fd);
        (void)::close(notify_channel_fd);
    }
    if (auto r = setup_landlock(prof, session_mounts); !r) {
        return r;
    }
    if (auto r = drop_all_capabilities_and_no_new_privs(); !r) {
        return r;
    }
    return {};
}

// Run inside the contained child between clone3 and exec. The signal pipe is
// the parent's mechanism for telling us the uid_map/gid_map are written —
// without that, all setuid/setgid calls in the child fail with EPERM.
[[noreturn]] void child_setup_and_exec(
    int sync_read_fd,
    int notify_channel_fd,
    int pipe_in_read,
    int pipe_in_write_close,
    int pipe_out_read_close,
    int pipe_out_write,
    int pipe_error_read_close,
    int pipe_error_write,
    int egress_channel_fd,
    const profile& prof,
    std::vector<std::string> argv,
    std::span<const linux_detail::inherited_stream_descriptor> inherited_streams,
    std::span<const supervisor::linux_detail::session_mount> session_mounts
) {
    // Install the parent-death signal before anything else. Doing it just
    // before exec left a window: if the supervisor died after the clone ack
    // but before that call, the signal was never armed and the agent survived
    // as an orphan. The sync read below still covers the earlier window, where
    // the supervisor dies before acknowledging and the pipe closes.
    if (::prctl(PR_SET_PDEATHSIG, SIGKILL) < 0) {
        std::fprintf(stderr, "glove child: prctl(PR_SET_PDEATHSIG): %s\n", std::strerror(errno));
        std::_Exit(125);
    }

    char ack = 0;
    while (true) {
        ::ssize_t n = ::read(sync_read_fd, &ack, 1);
        if (n == 1) {
            break;
        }
        if (n == 0) {
            std::_Exit(110);
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        std::fprintf(stderr, "glove child: sync read failed: %s\n", std::strerror(errno));
        std::_Exit(110);
    }
    ::close(sync_read_fd);

    // FS perimeter: make our mount namespace private, bind a minimal
    // rootfs, pivot_root into it.
    if (::mount("none", "/", nullptr, MS_REC | MS_PRIVATE, nullptr) < 0) {
        std::fprintf(stderr, "glove child: mount-private /: %s\n", std::strerror(errno));
        std::_Exit(120);
    }

    char new_root_buf[] = "/tmp/glove-rootfs-XXXXXX";
    char* new_root_cstr = ::mkdtemp(new_root_buf);
    if (new_root_cstr == nullptr) {
        std::fprintf(stderr, "glove child: mkdtemp: %s\n", std::strerror(errno));
        std::_Exit(121);
    }
    if (::mount("tmpfs", new_root_cstr, "tmpfs", MS_NOSUID, "size=128M") < 0) {
        std::fprintf(stderr, "glove child: mount tmpfs new_root: %s\n", std::strerror(errno));
        std::_Exit(122);
    }
    std::string new_root = new_root_cstr;

    if (auto r = build_rootfs(
            new_root, prof, argv.empty() ? std::string_view{} : argv[0], session_mounts, -1
        );
        !r) {
        std::fprintf(stderr, "glove child: rootfs: %s\n", r.error().c_str());
        std::_Exit(123);
    }
    if (auto r = pivot_into(new_root); !r) {
        std::fprintf(stderr, "glove child: pivot: %s\n", r.error().c_str());
        std::_Exit(124);
    }
    if (const auto bridged = bridged_loopback_ports(prof); !bridged.empty()) {
        if (auto installed =
                linux_detail::install_sandbox_egress_bridge(egress_channel_fd, bridged.span());
            !installed) {
            std::fprintf(stderr, "glove child: egress bridge: %s\n", installed.error().c_str());
            std::_Exit(125);
        }
    } else {
        close_fd(egress_channel_fd);
        if (prof.allow_loopback_listen) {
            if (auto lo = linux_detail::bring_up_loopback(); !lo) {
                std::fprintf(stderr, "glove child: loopback: %s\n", lo.error().c_str());
                std::_Exit(125);
            }
        }
    }

    // Seccomp, Landlock, and capability drop go after the rootfs pivot (so we
    // don't deny syscalls our setup needs) but before the agent's exec.
    if (auto r = install_child_containment_and_notify(
            prof, inherited_streams, session_mounts, notify_channel_fd
        );
        !r) {
        std::fprintf(stderr, "glove child: containment: %s\n", r.error().c_str());
        std::_Exit(125);
    }

    if (::dup2(pipe_in_read, STDIN_FILENO) < 0) {
        std::fprintf(stderr, "glove child: dup2 stdin: %s\n", std::strerror(errno));
        std::_Exit(111);
    }
    if (::dup2(pipe_out_write, STDOUT_FILENO) < 0) {
        std::fprintf(stderr, "glove child: dup2 stdout: %s\n", std::strerror(errno));
        std::_Exit(112);
    }
    if (::dup2(pipe_error_write, STDERR_FILENO) < 0) {
        std::fprintf(stderr, "glove child: dup2 stderr: %s\n", std::strerror(errno));
        std::_Exit(113);
    }
    ::close(pipe_in_read);
    ::close(pipe_in_write_close);
    ::close(pipe_out_read_close);
    ::close(pipe_out_write);
    ::close(pipe_error_read_close);
    ::close(pipe_error_write);

    if (prof.work_dir && ::chdir(prof.work_dir->c_str()) < 0) {
        std::fprintf(stderr, "glove child: chdir work_dir: %s\n", std::strerror(errno));
        std::_Exit(126);
    }
    if (auto environment = install_environment(prof); !environment) {
        std::fprintf(stderr, "glove child: environment: %s\n", environment.error().c_str());
        std::_Exit(126);
    }

    // Internal setup descriptors may occupy the reserved child numbers. Install only after
    // all setup users have closed them, then preserve exactly the sealed streams across exec.
    if (auto installed = install_inherited_streams(inherited_streams); !installed) {
        std::fprintf(stderr, "glove child: %s\n", installed.error().c_str());
        std::_Exit(125);
    }
    close_except_inherited(inherited_streams);

    std::vector<char*> argv_ptrs;
    argv_ptrs.reserve(argv.size() + 1);
    for (auto& a : argv) {
        argv_ptrs.push_back(a.data());
    }
    argv_ptrs.push_back(nullptr);

    ::execv(argv_ptrs[0], argv_ptrs.data());
    std::fprintf(stderr, "glove child: execv(%s): %s\n", argv_ptrs[0], std::strerror(errno));
    std::_Exit(127);
}

// Passthrough variant of the child path for `glove exec`: identical namespace +
// rootfs + seccomp setup, but the agent inherits the parent's stdio (0/1/2)
// instead of being wired to an MCP pipe. For running a real, self-driving agent
// contained but not driven as an MCP client.
[[noreturn]] void child_setup_and_exec_passthrough(
    int sync_read_fd,
    int notify_channel_fd,
    const profile& prof,
    std::vector<std::string> argv,
    std::span<const supervisor::linux_detail::session_mount> session_mounts,
    std::span<const linux_detail::inherited_stream_descriptor> inherited_streams,
    int agent_program_fd,
    int egress_channel_fd,
    child_stdio_capture capture
) {
    // Install the parent-death signal before anything else. Doing it just
    // before exec left a window: if the supervisor died after the clone ack
    // but before that call, the signal was never armed and the agent survived
    // as an orphan. The sync read below still covers the earlier window, where
    // the supervisor dies before acknowledging and the pipe closes.
    if (::prctl(PR_SET_PDEATHSIG, SIGKILL) < 0) {
        std::fprintf(stderr, "glove child: prctl(PR_SET_PDEATHSIG): %s\n", std::strerror(errno));
        std::_Exit(125);
    }

    char ack = 0;
    while (true) {
        ::ssize_t n = ::read(sync_read_fd, &ack, 1);
        if (n == 1) {
            break;
        }
        if (n == 0) {
            std::_Exit(110);
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        std::fprintf(stderr, "glove child: sync read failed: %s\n", std::strerror(errno));
        std::_Exit(110);
    }
    ::close(sync_read_fd);

    if (::mount("none", "/", nullptr, MS_REC | MS_PRIVATE, nullptr) < 0) {
        std::fprintf(stderr, "glove child: mount-private /: %s\n", std::strerror(errno));
        std::_Exit(120);
    }
    char new_root_buf[] = "/tmp/glove-rootfs-XXXXXX";
    char* new_root_cstr = ::mkdtemp(new_root_buf);
    if (new_root_cstr == nullptr) {
        std::fprintf(stderr, "glove child: mkdtemp: %s\n", std::strerror(errno));
        std::_Exit(121);
    }
    if (::mount("tmpfs", new_root_cstr, "tmpfs", MS_NOSUID, "size=128M") < 0) {
        std::fprintf(stderr, "glove child: mount tmpfs new_root: %s\n", std::strerror(errno));
        std::_Exit(122);
    }
    std::string new_root = new_root_cstr;
    if (auto r = build_rootfs(
            new_root,
            prof,
            argv.empty() ? std::string_view{} : argv[0],
            session_mounts,
            agent_program_fd
        );
        !r) {
        std::fprintf(stderr, "glove child: rootfs: %s\n", r.error().c_str());
        std::_Exit(123);
    }
    if (auto r = pivot_into(new_root); !r) {
        std::fprintf(stderr, "glove child: pivot: %s\n", r.error().c_str());
        std::_Exit(124);
    }
    if (auto captured = install_child_output_capture(capture); !captured) {
        std::fprintf(stderr, "glove child: %s\n", captured.error().c_str());
        std::_Exit(126);
    }

    if (const auto bridged = bridged_loopback_ports(prof); !bridged.empty()) {
        if (auto installed =
                linux_detail::install_sandbox_egress_bridge(egress_channel_fd, bridged.span());
            !installed) {
            std::fprintf(stderr, "glove child: egress bridge: %s\n", installed.error().c_str());
            std::_Exit(125);
        }
    } else {
        close_fd(egress_channel_fd);
        if (prof.allow_loopback_listen) {
            if (auto lo = linux_detail::bring_up_loopback(); !lo) {
                std::fprintf(stderr, "glove child: loopback: %s\n", lo.error().c_str());
                std::_Exit(125);
            }
        }
    }

    if (auto r = install_child_containment_and_notify(
            prof, inherited_streams, session_mounts, notify_channel_fd
        );
        !r) {
        std::fprintf(stderr, "glove child: containment: %s\n", r.error().c_str());
        std::_Exit(125);
    }

    // Start in the workspace so a coding agent operates on the project.
    if (prof.work_dir && !prof.work_dir->empty()) {
        if (::chdir(prof.work_dir->c_str()) < 0) {
            std::fprintf(stderr, "glove child: chdir work_dir: %s\n", std::strerror(errno));
            std::_Exit(126);
        }
    }

    if (auto environment = install_environment(prof); !environment) {
        std::fprintf(stderr, "glove child: environment: %s\n", environment.error().c_str());
        std::_Exit(126);
    }

    // Internal setup descriptors may occupy the reserved child numbers. Install only after
    // all setup users have closed them, then preserve exactly the sealed streams across exec.
    if (auto installed = install_inherited_streams(inherited_streams); !installed) {
        std::fprintf(stderr, "glove child: %s\n", installed.error().c_str());
        std::_Exit(125);
    }
    close_except_inherited(inherited_streams);

    std::vector<char*> argv_ptrs;
    argv_ptrs.reserve(argv.size() + 1);
    for (auto& a : argv) {
        argv_ptrs.push_back(a.data());
    }
    argv_ptrs.push_back(nullptr);

    ::execv(argv_ptrs[0], argv_ptrs.data());
    std::fprintf(stderr, "glove child: execv(%s): %s\n", argv_ptrs[0], std::strerror(errno));
    std::_Exit(127);
}

auto linux_resource_capabilities() noexcept -> resource_enforcement_capabilities {
    // The private managed seam composes Linux enforcement and structural
    // receipts. The public MCP child is not owned by that lifecycle and still
    // lacks authenticated audit/receipt delivery.
    return {};
}

auto start_parent_seccomp_monitor(
    int notify_channel_fd,
    ::pid_t child,
    escape_event_observer on_escape,
    linux_detail::seccomp_kill_callback kill_container
) -> std::expected<std::unique_ptr<linux_detail::seccomp_escape_monitor>, std::string> {
    if (notify_channel_fd < 0) {
        return std::unique_ptr<linux_detail::seccomp_escape_monitor>{};
    }
    auto notif_fd = linux_detail::receive_seccomp_notify_fd(notify_channel_fd);
    if (!notif_fd) {
        return std::unexpected(notif_fd.error());
    }
    auto monitor = linux_detail::seccomp_escape_monitor::start(
        *notif_fd,
        child,
        [observer = std::move(on_escape)](const linux_detail::seccomp_escape_info& info) {
            if (observer) {
                observer(
                    containment_escape_event{
                        .mechanism = "seccomp_user_notif",
                        .detail = info.syscall_name,
                        .pid = static_cast<std::int32_t>(info.pid),
                    }
                );
            } else {
                std::fprintf(
                    stderr,
                    "glove security: terminated sandbox on escape syscall '%s' (pid %d)\n",
                    info.syscall_name.c_str(),
                    static_cast<int>(info.pid)
                );
            }
        },
        std::move(kill_container)
    );
    if (!monitor) {
        return std::unexpected(monitor.error());
    }
    if (auto acked = linux_detail::send_seccomp_notify_ack(notify_channel_fd); !acked) {
        return std::unexpected(acked.error());
    }
    return monitor;
}

class linux_spawner final : public spawner {
public:
    [[nodiscard]] auto resource_capabilities() const noexcept
        -> resource_enforcement_capabilities override {
        return linux_resource_capabilities();
    }

    auto spawn(const profile& prof, const std::vector<std::string>& argv)
        -> std::expected<std::unique_ptr<agent_handle>, std::string> override {
        if (argv.empty()) {
            return std::unexpected(std::string{"spawner: empty argv"});
        }
        if (!prof.immutable_files.empty() || !prof.reserved_entries.empty()) {
            return std::unexpected(
                std::string{"immutable files and reserved entries are unavailable on Linux"}
            );
        }
        auto checked = validate(prof);
        if (!checked) {
            return std::unexpected(std::string{"profile: "} + checked.error());
        }
        if (!checked->unix_socket_endpoints.empty()) {
            return std::unexpected(std::string{unix_sockets_unsupported_on_linux});
        }
        if (!checked->listen_ports.empty()) {
            return std::unexpected(std::string{listen_ports_unsupported_on_linux});
        }
        if (auto limits = require_resource_enforcement(*checked, resource_capabilities());
            !limits) {
            return std::unexpected(limits.error());
        }
        std::vector<std::string> launch_argv = argv;
        auto program = resolve_program(*checked, launch_argv.front());
        if (!program) {
            return std::unexpected(program.error());
        }
        launch_argv.front() = std::move(*program);

        int pipe_in[2] = {-1, -1};    // parent writes pipe_in[1] -> child stdin
        int pipe_out[2] = {-1, -1};   // child stdout -> parent reads pipe_out[0]
        int pipe_error[2] = {-1, -1}; // child stderr -> parent drain worker
        int sync_pipe[2] = {-1, -1};  // parent → child uid-map ack
        int notify_sock[2] = {-1, -1};
        int egress_host_fd = -1;
        int egress_sandbox_fd = -1;

        if (::pipe2(pipe_in, O_CLOEXEC) != 0) {
            return std::unexpected(std::string{"pipe2(in): "} + std::strerror(errno));
        }
        if (::pipe2(pipe_out, O_CLOEXEC) != 0) {
            const int saved = errno;
            close_pipe_pair(pipe_in);
            return std::unexpected(std::string{"pipe2(out): "} + std::strerror(saved));
        }
        if (::pipe2(pipe_error, O_CLOEXEC) != 0) {
            const int saved = errno;
            close_pipe_pair(pipe_in);
            close_pipe_pair(pipe_out);
            return std::unexpected(std::string{"pipe2(error): "} + std::strerror(saved));
        }
        if (::pipe2(sync_pipe, O_CLOEXEC) != 0) {
            const int saved = errno;
            close_pipe_pair(pipe_in);
            close_pipe_pair(pipe_out);
            close_pipe_pair(pipe_error);
            return std::unexpected(std::string{"pipe2(sync): "} + std::strerror(saved));
        }
        if (checked->escape_policy == profile::seccomp_escape_policy::terminate_container) {
            if (auto created = linux_detail::create_seccomp_notify_channel(notify_sock); !created) {
                close_pipe_pair(pipe_in);
                close_pipe_pair(pipe_out);
                close_pipe_pair(pipe_error);
                close_pipe_pair(sync_pipe);
                return std::unexpected(created.error());
            }
        }
        if (!bridged_loopback_ports(*checked).empty()) {
            auto channel = linux_detail::create_egress_channel();
            if (!channel) {
                close_pipe_pair(pipe_in);
                close_pipe_pair(pipe_out);
                close_pipe_pair(pipe_error);
                close_pipe_pair(sync_pipe);
                close_pipe_pair(notify_sock);
                return std::unexpected(channel.error());
            }
            egress_host_fd = channel->host_fd;
            egress_sandbox_fd = channel->sandbox_fd;
        }

        clone_args_v3 ca{};
        ca.flags = static_cast<std::uint64_t>(CLONE_NEWUSER) | CLONE_NEWNS | CLONE_NEWPID |
                   CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS;
        ca.exit_signal = SIGCHLD;

        const long pid = sys_clone3(&ca, sizeof(ca));
        if (pid < 0) {
            const int saved = errno;
            close_pipe_pair(pipe_in);
            close_pipe_pair(pipe_out);
            close_pipe_pair(pipe_error);
            close_pipe_pair(sync_pipe);
            close_pipe_pair(notify_sock);
            close_fd(egress_host_fd);
            close_fd(egress_sandbox_fd);
            return std::unexpected(std::string{"clone3: "} + std::strerror(saved));
        }

        if (pid == 0) {
            // Child. Close the parent-only ends; the helper handles the
            // rest. fcntl(F_SETFD) on inherited fds was set to CLOEXEC by
            // pipe2; clear that on the ones we keep.
            ::close(sync_pipe[1]);
            close_fd(notify_sock[0]);
            ::fcntl(pipe_in[0], F_SETFD, 0);
            ::fcntl(pipe_out[1], F_SETFD, 0);
            ::fcntl(pipe_error[1], F_SETFD, 0);
            close_fd(egress_host_fd);
            child_setup_and_exec(
                sync_pipe[0],
                notify_sock[1],
                pipe_in[0],
                pipe_in[1],
                pipe_out[0],
                pipe_out[1],
                pipe_error[0],
                pipe_error[1],
                egress_sandbox_fd,
                *checked,
                launch_argv,
                {},
                {}
            );
        }

        // Parent.
        const ::pid_t child = static_cast<::pid_t>(pid);
        ::close(pipe_in[0]);
        ::close(pipe_out[1]);
        ::close(pipe_error[1]);
        ::close(sync_pipe[0]);
        close_fd(notify_sock[1]);
        close_fd(egress_sandbox_fd);

        if (auto uid_ok = setup_uid_map(child); !uid_ok) {
            ::close(pipe_in[1]);
            ::close(pipe_out[0]);
            ::close(pipe_error[0]);
            ::close(sync_pipe[1]);
            close_fd(notify_sock[0]);
            close_fd(egress_host_fd);
            ::kill(child, SIGKILL);
            int status = 0;
            ::waitpid(child, &status, 0);
            return std::unexpected(uid_ok.error());
        }

        std::unique_ptr<linux_detail::host_egress_bridge> egress;
        if (const auto bridged = bridged_loopback_ports(*checked); !bridged.empty()) {
            auto started = linux_detail::start_host_egress_bridge(egress_host_fd, bridged.span());
            egress_host_fd = -1;
            if (!started) {
                ::close(pipe_in[1]);
                ::close(pipe_out[0]);
                ::close(pipe_error[0]);
                ::close(sync_pipe[1]);
                close_fd(notify_sock[0]);
                ::kill(child, SIGKILL);
                int status = 0;
                ::waitpid(child, &status, 0);
                return std::unexpected(started.error());
            }
            egress = std::move(*started);
        }

        // Tell the child it can proceed with setup and seccomp load.
        const char go = '1';
        if (::write(sync_pipe[1], &go, 1) != 1) {
            const int saved = errno;
            ::close(pipe_in[1]);
            ::close(pipe_out[0]);
            ::close(pipe_error[0]);
            ::close(sync_pipe[1]);
            close_fd(notify_sock[0]);
            egress.reset();
            ::kill(child, SIGKILL);
            int status = 0;
            ::waitpid(child, &status, 0);
            return std::unexpected(std::string{"sync write: "} + std::strerror(saved));
        }
        ::close(sync_pipe[1]);

        auto seccomp_monitor = start_parent_seccomp_monitor(notify_sock[0], child, {}, {});
        close_fd(notify_sock[0]);
        if (!seccomp_monitor) {
            ::close(pipe_in[1]);
            ::close(pipe_out[0]);
            ::close(pipe_error[0]);
            egress.reset();
            ::kill(child, SIGKILL);
            int status = 0;
            ::waitpid(child, &status, 0);
            return std::unexpected(seccomp_monitor.error());
        }

        detail::output_pump_options output_options;
        output_options.stdout_fd = pipe_out[0];
        output_options.stderr_fd = pipe_error[0];
        // A bounded Sage event sink is not connected yet. Draining without a
        // sink prevents inherited-terminal backpressure from stalling output
        // accounting or the MCP stdout channel.
        auto output = detail::output_pump::create(std::move(output_options));
        if (!output) {
            ::close(pipe_in[1]);
            ::close(pipe_out[0]);
            ::close(pipe_error[0]);
            seccomp_monitor->reset();
            egress.reset();
            ::kill(child, SIGKILL);
            int status = 0;
            ::waitpid(child, &status, 0);
            return std::unexpected(output.error());
        }
        auto t = std::make_unique<pipe_transport>(pipe_in[1], std::move(*output));
        return std::make_unique<linux_agent_handle>(
            child, std::move(t), std::move(egress), std::move(*seccomp_monitor)
        );
    }
};

auto path_within(const std::filesystem::path& candidate, const std::filesystem::path& root)
    -> bool {
    const auto mismatch =
        std::mismatch(root.begin(), root.end(), candidate.begin(), candidate.end());
    return mismatch.first == root.end();
}

auto validate_managed_mounts(
    std::span<const supervisor::linux_detail::session_mount> mounts, std::string_view agent_program
) -> std::expected<void, std::string> {
    if (mounts.size() < 2) {
        return std::unexpected(std::string{"managed session is missing scratch mounts"});
    }
    bool has_tmp = false;
    bool has_var_tmp = false;
    std::set<std::string> targets;
    std::vector<std::filesystem::path> target_paths;
    target_paths.reserve(mounts.size());
    const std::filesystem::path program{agent_program};
    for (const auto& mount : mounts) {
        const std::filesystem::path target{mount.target_path};
        if (mount.descriptor_fd < 0 || !target.is_absolute() || target == target.root_path() ||
            target.lexically_normal() != target || !targets.insert(mount.target_path).second ||
            path_within(target, program) || path_within(program, target)) {
            return std::unexpected(std::string{"invalid managed session mount set"});
        }

        struct ::stat status{};

        if (::fstat(mount.descriptor_fd, &status) < 0 ||
            (mount.directory != static_cast<bool>(S_ISDIR(status.st_mode))) ||
            (!S_ISDIR(status.st_mode) && !S_ISREG(status.st_mode))) {
            return std::unexpected(std::string{"invalid managed session mount descriptor"});
        }
        for (std::size_t index = 0; index < target_paths.size(); ++index) {
            const auto& existing = target_paths[index];
            const auto& existing_mount = mounts[index];
            const bool layered_secret =
                existing_mount.runtime_adapter_id && mount.secret_handle &&
                mount.secret_runtime_id &&
                *existing_mount.runtime_adapter_id == *mount.secret_runtime_id &&
                existing_mount.target_path == "/home/agent" && target != existing &&
                path_within(target, existing);
            if ((path_within(target, existing) || path_within(existing, target)) &&
                !layered_secret) {
                return std::unexpected(std::string{"overlapping managed session mount targets"});
            }
        }
        target_paths.push_back(target);
        has_tmp = has_tmp || mount.target_path == "/tmp";
        has_var_tmp = has_var_tmp || mount.target_path == "/var/tmp";
    }
    if (!has_tmp || !has_var_tmp) {
        return std::unexpected(std::string{"managed session requires /tmp and /var/tmp mounts"});
    }
    return {};
}

struct prepared_managed_launch {
    profile checked_profile;
    std::vector<std::string> argv;
    std::vector<supervisor::linux_detail::session_mount> mounts;
    owned_fd executable_mount;
    linux_detail::managed_launch_binding binding;
};

auto prepare_managed_launch(
    const profile& prof,
    const std::vector<std::string>& argv,
    const linux_detail::linux_resource_lifecycle& lifecycle,
    std::string_view controller_plan_digest
) -> std::expected<prepared_managed_launch, std::string> {
    if (argv.empty()) {
        return std::unexpected(std::string{"managed session: empty argv"});
    }
    // Managed work directories are lifecycle projections and therefore are
    // not present in the ordinary profile filesystem rules. Validate the
    // base profile first; bind_managed_launch_projection_from_fd performs the
    // authoritative backing-mount check below before any child is released.
    if (!prof.immutable_files.empty() || !prof.reserved_entries.empty()) {
        return std::unexpected(
            std::string{"immutable files and reserved entries are unavailable on Linux"}
        );
    }
    auto profile_without_managed_work_dir = prof;
    const auto managed_work_dir = profile_without_managed_work_dir.work_dir;
    profile_without_managed_work_dir.work_dir.reset();
    auto checked = validate(profile_without_managed_work_dir);
    if (!checked) {
        return std::unexpected(std::string{"profile: "} + checked.error());
    }
    checked->work_dir = managed_work_dir;
    if (!checked->service_ports.empty()) {
        return std::unexpected(std::string{service_ports_unsupported_on_linux});
    }
    if (!checked->unix_socket_endpoints.empty()) {
        return std::unexpected(std::string{unix_sockets_unsupported_on_linux});
    }
    if (!checked->listen_ports.empty()) {
        return std::unexpected(std::string{listen_ports_unsupported_on_linux});
    }
    if (checked->required_limits != std::optional<resource_limits>{lifecycle.limits()}) {
        return std::unexpected(std::string{"managed session resource limits mismatch"});
    }
    std::vector<std::string> launch_argv = argv;
    auto program = resolve_program(*checked, launch_argv.front());
    if (!program) {
        return std::unexpected(program.error());
    }
    launch_argv.front() = std::move(*program);
    const owned_fd executable{::open( // NOLINT(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
        launch_argv.front().c_str(),
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW
    )};
    if (executable.get() < 0) {
        return std::unexpected(std::string{"open managed executable: "} + errno_message(errno));
    }
    auto mounts = lifecycle.mounts();
    if (auto valid = validate_managed_mounts(mounts, launch_argv.front()); !valid) {
        return std::unexpected(valid.error());
    }
    auto binding = linux_detail::bind_managed_launch_projection_from_fd(
        *checked,
        launch_argv,
        mounts,
        controller_plan_digest,
        executable.get(),
        lifecycle.inherited_streams()
    );
    if (!binding) {
        return std::unexpected(binding.error());
    }
    owned_fd executable_mount{static_cast<int>(
        // Linux has no typed libc wrapper for open_tree(2).
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
        ::syscall(
            SYS_open_tree, executable.get(), "", AT_EMPTY_PATH | OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC
        )
    )};
    if (executable_mount.get() < 0) {
        return std::unexpected(
            std::string{"clone managed executable mount: "} + errno_message(errno)
        );
    }
    return prepared_managed_launch{
        .checked_profile = std::move(*checked),
        .argv = std::move(launch_argv),
        .mounts = std::move(mounts),
        .executable_mount = std::move(executable_mount),
        .binding = std::move(*binding),
    };
}

auto launch_passthrough_child(
    const profile& prof,
    const std::vector<std::string>& launch_argv,
    std::span<const supervisor::linux_detail::session_mount> mounts,
    linux_detail::linux_resource_lifecycle* lifecycle,
    int agent_program_fd,
    bool capture_output,
    const linux_detail::managed_session_start_gate* before_child_release,
    escape_event_observer on_escape = {}
) -> std::expected<launched_sandbox_child, std::string> {
    if (capture_output && lifecycle == nullptr) {
        return std::unexpected(std::string{"captured output requires a resource lifecycle"});
    }
    bool clone_directly_into_cgroup = false;
    if (lifecycle != nullptr) {
        auto compatible = current_user_namespace_has_full_identity_map();
        if (!compatible) {
            return std::unexpected(compatible.error());
        }
        clone_directly_into_cgroup = *compatible;
    }
    int sync_pipe[2] = {-1, -1};
    if (::pipe2(sync_pipe, O_CLOEXEC) != 0) {
        return std::unexpected(std::string{"pipe2(sync): "} + errno_message(errno));
    }
    int notify_sock[2] = {-1, -1};
    if (prof.escape_policy == profile::seccomp_escape_policy::terminate_container) {
        if (auto created = linux_detail::create_seccomp_notify_channel(notify_sock); !created) {
            close_pipe_pair(sync_pipe);
            return std::unexpected(created.error());
        }
    }
    int pipe_out[2] = {-1, -1};
    int pipe_error[2] = {-1, -1};
    int egress_host_fd = -1;
    int egress_sandbox_fd = -1;
    if (capture_output && ::pipe2(pipe_out, O_CLOEXEC) != 0) {
        const int saved = errno;
        close_pipe_pair(sync_pipe);
        close_pipe_pair(notify_sock);
        return std::unexpected(std::string{"pipe2(managed stdout): "} + errno_message(saved));
    }
    if (capture_output && ::pipe2(pipe_error, O_CLOEXEC) != 0) {
        const int saved = errno;
        close_pipe_pair(sync_pipe);
        close_pipe_pair(notify_sock);
        close_pipe_pair(pipe_out);
        return std::unexpected(std::string{"pipe2(managed stderr): "} + errno_message(saved));
    }
    if (!bridged_loopback_ports(prof).empty()) {
        auto channel = linux_detail::create_egress_channel();
        if (!channel) {
            close_pipe_pair(sync_pipe);
            close_pipe_pair(notify_sock);
            close_pipe_pair(pipe_out);
            close_pipe_pair(pipe_error);
            return std::unexpected(channel.error());
        }
        egress_host_fd = channel->host_fd;
        egress_sandbox_fd = channel->sandbox_fd;
    }

    clone_args_v3 arguments{};
    arguments.flags = static_cast<std::uint64_t>(CLONE_NEWUSER) | CLONE_NEWNS | CLONE_NEWPID |
                      CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS;
    arguments.exit_signal = SIGCHLD;
    if (lifecycle != nullptr) {
        if (lifecycle->cgroup_fd() < 0) {
            close_pipe_pair(sync_pipe);
            close_pipe_pair(notify_sock);
            close_pipe_pair(pipe_out);
            close_pipe_pair(pipe_error);
            return std::unexpected(std::string{"managed session cgroup is closed"});
        }
        if (clone_directly_into_cgroup) {
            arguments.flags |= glove_clone_into_cgroup;
            arguments.cgroup = static_cast<std::uint64_t>(lifecycle->cgroup_fd());
        }
    }

    const long pid = sys_clone3(&arguments, sizeof(arguments));
    if (pid < 0) {
        const int saved = errno;
        close_pipe_pair(sync_pipe);
        close_pipe_pair(notify_sock);
        close_pipe_pair(pipe_out);
        close_pipe_pair(pipe_error);
        close_fd(egress_host_fd);
        close_fd(egress_sandbox_fd);
        return std::unexpected(std::string{"clone3: "} + errno_message(saved));
    }
    if (pid == 0) {
        ::close(sync_pipe[1]);
        close_fd(notify_sock[0]);
        close_fd(egress_host_fd);
        child_setup_and_exec_passthrough(
            sync_pipe[0],
            notify_sock[1],
            prof,
            launch_argv,
            mounts,
            lifecycle != nullptr ? std::span{lifecycle->inherited_streams()}
                                 : std::span<const linux_detail::inherited_stream_descriptor>{},
            agent_program_fd,
            egress_sandbox_fd,
            {
                .stdout_read_close = pipe_out[0],
                .stdout_write = pipe_out[1],
                .stderr_read_close = pipe_error[0],
                .stderr_write = pipe_error[1],
            }
        );
    }

    if (lifecycle != nullptr) {
        lifecycle->close_inherited_streams_after_clone();
    }
    const ::pid_t child = static_cast<::pid_t>(pid);
    ::close(sync_pipe[0]);
    close_fd(notify_sock[1]);
    ::close(pipe_out[1]);
    pipe_out[1] = -1;
    ::close(pipe_error[1]);
    pipe_error[1] = -1;
    close_fd(egress_sandbox_fd);
    std::unique_ptr<linux_detail::host_egress_bridge> egress;
    std::unique_ptr<linux_detail::seccomp_escape_monitor> seccomp_monitor;
    auto fail = [&](std::string message) -> std::expected<launched_sandbox_child, std::string> {
        ::close(sync_pipe[1]);
        close_fd(notify_sock[0]);
        close_pipe_pair(pipe_out);
        close_pipe_pair(pipe_error);
        close_fd(egress_host_fd);
        seccomp_monitor.reset();
        egress.reset();
        static_cast<void>(::kill(child, SIGKILL));
        int status = 0;
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        return std::unexpected(std::move(message));
    };
    if (auto mapped = setup_uid_map(child); !mapped) {
        return fail(mapped.error());
    }
    if (lifecycle != nullptr) {
        if (auto attached = lifecycle->attach(child); !attached) {
            return fail(attached.error());
        }
    }
    if (const auto bridged = bridged_loopback_ports(prof); !bridged.empty()) {
        auto started = linux_detail::start_host_egress_bridge(egress_host_fd, bridged.span());
        egress_host_fd = -1;
        if (!started) {
            return fail(started.error());
        }
        egress = std::move(*started);
    }
    std::unique_ptr<detail::output_pump> output;
    if (capture_output) {
        detail::output_pump_options options;
        options.stdout_fd = pipe_out[0];
        options.stderr_fd = pipe_error[0];
        options.discard_stdout = true;
        options.monitor = lifecycle->monitor();
        auto created = detail::output_pump::create(std::move(options));
        if (!created) {
            return fail(created.error());
        }
        output = std::move(*created);
        pipe_out[0] = -1;
        pipe_error[0] = -1;
    }
    if (before_child_release != nullptr && *before_child_release) {
        try {
            if (auto released = (*before_child_release)(child); !released) {
                return fail(std::string{"managed session child-release gate: "} + released.error());
            }
        } catch (const std::exception& error) {
            return fail(std::string{"managed session child-release gate threw: "} + error.what());
        } catch (...) {
            return fail(std::string{"managed session child-release gate threw"});
        }
    }
    const char proceed = '1';
    if (::write(sync_pipe[1], &proceed, 1) != 1) {
        return fail(std::string{"sync write: "} + errno_message(errno));
    }
    ::close(sync_pipe[1]);
    sync_pipe[1] = -1;
    linux_detail::seccomp_kill_callback kill_cb;
    if (lifecycle != nullptr) {
        kill_cb = [monitor = lifecycle->monitor()] {
            if (monitor != nullptr) {
                static_cast<void>(
                    monitor->request_termination(resource_termination_cause::supervisor_error)
                );
            }
        };
    }
    auto started_monitor = start_parent_seccomp_monitor(
        notify_sock[0], child, std::move(on_escape), std::move(kill_cb)
    );
    close_fd(notify_sock[0]);
    if (!started_monitor) {
        return fail(started_monitor.error());
    }
    seccomp_monitor = std::move(*started_monitor);
    return launched_sandbox_child{
        .pid = child,
        .output = std::move(output),
        .egress = std::move(egress),
        .seccomp_monitor = std::move(seccomp_monitor),
    };
}

auto launch_pty_child(
    const profile& prof,
    const std::vector<std::string>& launch_argv,
    std::span<const supervisor::linux_detail::session_mount> mounts,
    linux_detail::linux_resource_lifecycle& lifecycle,
    int agent_program_fd,
    const linux_detail::managed_pty_session_options& options,
    const linux_detail::managed_session_start_gate& before_child_release,
    escape_event_observer on_escape = {}
) -> std::expected<launched_pty_child, std::string> {
    if (lifecycle.cgroup_fd() < 0) {
        return std::unexpected(std::string{"managed PTY session cgroup is closed"});
    }
    auto clone_directly_into_cgroup = current_user_namespace_has_full_identity_map();
    if (!clone_directly_into_cgroup) {
        return std::unexpected(clone_directly_into_cgroup.error());
    }
    auto terminal_pair = linux_detail::open_pty_pair();
    if (!terminal_pair) {
        return std::unexpected(terminal_pair.error());
    }
    int sync_pipe[2] = {-1, -1};
    if (::pipe2(sync_pipe, O_CLOEXEC) != 0) {
        return std::unexpected(std::string{"pipe2(PTY sync): "} + errno_message(errno));
    }
    int notify_sock[2] = {-1, -1};
    if (prof.escape_policy == profile::seccomp_escape_policy::terminate_container) {
        if (auto created = linux_detail::create_seccomp_notify_channel(notify_sock); !created) {
            close_pipe_pair(sync_pipe);
            return std::unexpected(created.error());
        }
    }
    int egress_host_fd = -1;
    int egress_sandbox_fd = -1;
    if (!bridged_loopback_ports(prof).empty()) {
        auto channel = linux_detail::create_egress_channel();
        if (!channel) {
            close_pipe_pair(sync_pipe);
            close_pipe_pair(notify_sock);
            return std::unexpected(channel.error());
        }
        egress_host_fd = channel->host_fd;
        egress_sandbox_fd = channel->sandbox_fd;
    }

    clone_args_v3 arguments{};
    arguments.flags = static_cast<std::uint64_t>(CLONE_NEWUSER) | CLONE_NEWNS | CLONE_NEWPID |
                      CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS;
    arguments.exit_signal = SIGCHLD;
    if (*clone_directly_into_cgroup) {
        arguments.flags |= glove_clone_into_cgroup;
        arguments.cgroup = static_cast<std::uint64_t>(lifecycle.cgroup_fd());
    }
    const long pid = sys_clone3(&arguments, sizeof(arguments));
    if (pid < 0) {
        const int saved = errno;
        close_pipe_pair(sync_pipe);
        close_pipe_pair(notify_sock);
        close_fd(egress_host_fd);
        close_fd(egress_sandbox_fd);
        return std::unexpected(std::string{"clone3 PTY child: "} + errno_message(saved));
    }
    if (pid == 0) {
        ::close(sync_pipe[1]);
        close_fd(notify_sock[0]);
        close_fd(egress_host_fd);
        child_setup_and_exec_passthrough(
            sync_pipe[0],
            notify_sock[1],
            prof,
            launch_argv,
            mounts,
            std::span{lifecycle.inherited_streams()},
            agent_program_fd,
            egress_sandbox_fd,
            {
                .terminal_master_close = terminal_pair->master_fd(),
                .terminal_slave = terminal_pair->slave_fd(),
            }
        );
    }

    lifecycle.close_inherited_streams_after_clone();
    const ::pid_t child = static_cast<::pid_t>(pid);
    ::close(sync_pipe[0]);
    sync_pipe[0] = -1;
    close_fd(notify_sock[1]);
    terminal_pair->close_slave();
    close_fd(egress_sandbox_fd);
    std::unique_ptr<linux_detail::host_egress_bridge> egress;
    std::unique_ptr<linux_detail::pty_session_channel> terminal;
    std::unique_ptr<linux_detail::seccomp_escape_monitor> seccomp_monitor;
    auto fail = [&](std::string message) -> std::expected<launched_pty_child, std::string> {
        close_pipe_pair(sync_pipe);
        close_fd(notify_sock[0]);
        close_fd(egress_host_fd);
        seccomp_monitor.reset();
        egress.reset();
        terminal.reset();
        static_cast<void>(::kill(child, SIGKILL));
        int status = 0;
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        return std::unexpected(std::move(message));
    };
    if (auto mapped = setup_uid_map(child); !mapped) {
        return fail(mapped.error());
    }
    if (auto attached = lifecycle.attach(child); !attached) {
        return fail(attached.error());
    }
    if (const auto bridged = bridged_loopback_ports(prof); !bridged.empty()) {
        auto started = linux_detail::start_host_egress_bridge(egress_host_fd, bridged.span());
        egress_host_fd = -1;
        if (!started) {
            return fail(started.error());
        }
        egress = std::move(*started);
    }
    auto channel = linux_detail::pty_session_channel::create({
        .master_fd = terminal_pair->release_master(),
        .transcript_bytes = options.transcript_bytes,
        .max_read_bytes = options.max_read_bytes,
        .max_input_frame_bytes = options.max_input_frame_bytes,
        .input_timeout_ms = options.input_timeout_ms,
        .monitor = lifecycle.monitor(),
        .refinement_evaluator = options.refinement_evaluator,
    });
    if (!channel) {
        return fail(channel.error());
    }
    terminal = std::move(*channel);
    if (auto resized = terminal->resize(options.initial_rows, options.initial_columns); !resized) {
        return fail(resized.error());
    }
    if (before_child_release) {
        try {
            if (auto released = before_child_release(child); !released) {
                return fail(std::string{"managed PTY child-release gate: "} + released.error());
            }
        } catch (const std::exception& error) {
            return fail(std::string{"managed PTY child-release gate threw: "} + error.what());
        } catch (...) {
            return fail(std::string{"managed PTY child-release gate threw"});
        }
    }
    constexpr char proceed = '1';
    if (::write(sync_pipe[1], &proceed, 1) != 1) {
        return fail(std::string{"PTY sync write: "} + errno_message(errno));
    }
    ::close(sync_pipe[1]);
    sync_pipe[1] = -1;
    auto started_monitor = start_parent_seccomp_monitor(
        notify_sock[0], child, std::move(on_escape), [monitor = lifecycle.monitor()] {
            if (monitor != nullptr) {
                static_cast<void>(
                    monitor->request_termination(resource_termination_cause::supervisor_error)
                );
            }
        }
    );
    close_fd(notify_sock[0]);
    if (!started_monitor) {
        return fail(started_monitor.error());
    }
    seccomp_monitor = std::move(*started_monitor);
    return launched_pty_child{
        .pid = child,
        .terminal = std::move(terminal),
        .egress = std::move(egress),
        .seccomp_monitor = std::move(seccomp_monitor),
    };
}

auto wait_for_child(::pid_t child) -> std::expected<int, std::string> {
    int status = 0;
    while (::waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        return std::unexpected(std::string{"waitpid: "} + errno_message(errno));
    }
    return status;
}

// Termination signals sent to glove while a passthrough agent runs. The
// handler only publishes which signal arrived; the waiting thread alone sends
// signals, and only to a child it has not reaped, so no pid is ever reused
// under it.
constexpr std::array termination_signal_numbers{SIGINT, SIGQUIT, SIGTERM, SIGHUP};
std::atomic_flag termination_signals_owned = ATOMIC_FLAG_INIT;
detail::signal_mailbox termination_mailbox;

extern "C" void publish_termination_signal(int number) {
    const int saved_errno = errno;
    const auto captured = termination_mailbox.capture();
    for (std::size_t index = 0; index != termination_signal_numbers.size(); ++index) {
        if (termination_signal_numbers[index] == number) {
            static_cast<void>(
                termination_mailbox.publish(captured, detail::signal_mailbox::token{1} << index)
            );
        }
    }
    errno = saved_errno;
}

// Owns the four dispositions for one wait. A signal that was already ignored
// (nohup, for one) stays ignored. A second concurrent wait in the same process
// installs nothing and behaves as before.
class termination_signals {
public:
    termination_signals() noexcept {
        if (termination_signals_owned.test_and_set() || !termination_mailbox.arm()) {
            return;
        }
        owner_ = true;
        for (std::size_t index = 0; index != termination_signal_numbers.size(); ++index) {
            struct sigaction current{};
            if (::sigaction(termination_signal_numbers[index], nullptr, &current) != 0 ||
                current.sa_handler == SIG_IGN) {
                continue;
            }
            struct sigaction action{};
            action.sa_handler = publish_termination_signal;
            ::sigemptyset(&action.sa_mask);
            if (::sigaction(termination_signal_numbers[index], &action, &previous_[index]) == 0) {
                installed_[index] = true;
            }
        }
    }

    termination_signals(const termination_signals&) = delete;
    auto operator=(const termination_signals&) -> termination_signals& = delete;
    termination_signals(termination_signals&&) = delete;
    auto operator=(termination_signals&&) -> termination_signals& = delete;

    ~termination_signals() noexcept {
        if (!owner_) {
            return;
        }
        for (std::size_t index = 0; index != termination_signal_numbers.size(); ++index) {
            if (installed_[index]) {
                static_cast<void>(
                    ::sigaction(termination_signal_numbers[index], &previous_[index], nullptr)
                );
            }
        }
        termination_mailbox.disarm();
        termination_signals_owned.clear();
    }

    // The signals that arrived since the last call, as numbers.
    auto take() noexcept -> std::vector<int> {
        std::vector<int> arrived;
        if (!owner_) {
            return arrived;
        }
        const auto pending = termination_mailbox.take();
        for (std::size_t index = 0; index != termination_signal_numbers.size(); ++index) {
            if ((pending & (detail::signal_mailbox::token{1} << index)) != 0) {
                arrived.push_back(termination_signal_numbers[index]);
            }
        }
        return arrived;
    }

private:
    bool owner_ = false;
    std::array<bool, termination_signal_numbers.size()> installed_{};
    std::array<struct sigaction, termination_signal_numbers.size()> previous_{};
};

// Waits for CHILD and returns its exit code, 128 plus the signal that ended
// it, or 128 plus the signal glove was asked to stop with when the child then
// exited 0. A termination signal sent to glove is passed to the child; if the
// child is still alive after the grace period it is killed. The child is the
// init of its pid namespace: the kernel drops a signal it has no handler for,
// except SIGKILL, and killing it ends every process in the namespace.
auto wait_for_passthrough_child(::pid_t child, std::chrono::milliseconds grace)
    -> std::expected<int, std::string> {
    termination_signals signals;
    using clock = std::chrono::steady_clock;
    std::optional<clock::time_point> deadline;
    int requested = 0;
    bool killed = false;
    for (;;) {
        for (const int number : signals.take()) {
            static_cast<void>(::kill(child, number));
            if (!deadline) {
                requested = number;
                deadline = clock::now() + grace;
            }
        }
        siginfo_t observed{};
        if (::waitid(P_PID, static_cast<id_t>(child), &observed, WEXITED | WNOHANG | WNOWAIT) !=
            0) {
            if (errno != EINTR) {
                return std::unexpected(std::string{"waitid: "} + errno_message(errno));
            }
        } else if (observed.si_pid == child) {
            break;
        }
        if (deadline && !killed && clock::now() >= *deadline) {
            static_cast<void>(::kill(child, SIGKILL));
            killed = true;
        }
        const struct timespec tick{.tv_sec = 0, .tv_nsec = 5'000'000};
        static_cast<void>(::nanosleep(&tick, nullptr));
    }
    auto status = wait_for_child(child);
    if (!status) {
        return std::unexpected(status.error());
    }
    if (WIFSIGNALED(*status)) {
        return 128 + WTERMSIG(*status);
    }
    const int code = WIFEXITED(*status) ? WEXITSTATUS(*status) : -1;
    return code == 0 && requested != 0 ? 128 + requested : code;
}

auto current_epoch_ms() -> std::uint64_t {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now).count()
    );
}

auto make_managed_receipt(
    const resource_limits& limits,
    const linux_detail::managed_launch_binding& binding,
    const linux_detail::linux_resource_terminal_observation& terminal
) -> std::expected<resource_enforcement_receipt, std::string> {
    resource_enforcement_receipt receipt{
        .schema_version = 1,
        .profile_digest = binding.profile_digest,
        .backend = sandbox_backend::linux_production,
        .backend_id = "linux-production:cgroup-v2-v1",
        .configured_limits = limits,
        .mechanisms = linux_detail::managed_session_capabilities(),
        .observed = terminal.observed,
        .termination_cause = terminal.termination_cause,
        .exit_code = terminal.exit_code,
        .started_at_ms = terminal.started_at_ms,
        .finished_at_ms = terminal.finished_at_ms,
        .library_projections = binding.library_projections,
        .retained_changes = {},
    };
    receipt.retained_changes.reserve(terminal.retained_changes.size());
    for (const auto& manifest : terminal.retained_changes) {
        receipt.retained_changes.push_back({
            .exposure_id = manifest.exposure_id,
            .generation = manifest.generation,
            .scope_digest = manifest.scope_digest,
            .source_identity_digest = manifest.source_identity_digest,
            .baseline_tree_digest = manifest.baseline_tree_digest,
            .staged_tree_digest = manifest.staged_tree_digest,
            .manifest_digest = manifest.manifest_digest,
            .created = manifest.created,
            .modified = manifest.modified,
            .renamed = manifest.renamed,
            .removed = manifest.removed,
            .before_bytes = manifest.before_bytes,
            .after_bytes = manifest.after_bytes,
        });
    }
    auto valid = validate_resource_enforcement_receipt(
        receipt,
        limits,
        linux_detail::managed_session_capabilities(),
        sandbox_backend::linux_production,
        binding.profile_digest
    );
    if (!valid) {
        return std::unexpected(
            std::string{"managed session produced invalid receipt: "} + valid.error()
        );
    }
    return receipt;
}

} // namespace

struct linux_detail::managed_pty_session::implementation {
    implementation(
        ::pid_t child_pid,
        managed_launch_binding launch_binding,
        resource_limits configured_limits,
        std::unique_ptr<linux_resource_lifecycle> resource_lifecycle,
        std::unique_ptr<pty_session_channel> terminal_channel
    )
        : child{child_pid},
          binding{std::move(launch_binding)},
          limits{configured_limits},
          lifecycle{std::move(resource_lifecycle)},
          terminal{std::move(terminal_channel)} {}

    implementation(const implementation&) = delete;
    auto operator=(const implementation&) -> implementation& = delete;

    ~implementation() {
        if (waiter.joinable() && waiter.get_id() != std::this_thread::get_id()) {
            waiter.join();
        }
    }

    auto start_waiter() -> std::expected<void, std::string> {
        try {
            waiter = std::thread{[this] { wait_for_terminal(); }};
            return {};
        } catch (const std::system_error& error) {
            return std::unexpected(std::string{"start managed PTY waiter: "} + error.what());
        }
    }

    void wait_for_terminal() noexcept {
        try {
            auto status = wait_for_child(child);
            if (!status) {
                publish_error(status.error());
                return;
            }
            const std::lock_guard lock{state_mutex};
            if (auto drained = terminal->finish_draining(); !drained) {
                static_cast<void>(lifecycle->monitor()->request_termination(
                    resource_termination_cause::supervisor_error
                ));
            }
            auto observation = lifecycle->finish(*status, current_epoch_ms());
            if (!observation) {
                publish_error_locked(observation.error());
                return;
            }
            auto produced = make_managed_receipt(limits, binding, *observation);
            if (!produced) {
                publish_error_locked(produced.error());
                return;
            }
            if (refinement_evaluator) {
                auto transcript_commitment = terminal->transcript_commitment();
                if (!transcript_commitment) {
                    publish_error_locked(transcript_commitment.error());
                    return;
                }
                auto evaluated = refinement_evaluator->finish(*produced, *transcript_commitment);
                if (!evaluated) {
                    publish_error_locked(evaluated.error());
                    return;
                }
                refinement_receipt = std::move(*evaluated);
            }
            receipt = std::move(*produced);
            finished = true;
            state_changed.notify_all();
        } catch (const std::exception& error) {
            publish_error(std::string{"managed PTY waiter failed: "} + error.what());
        } catch (...) {
            publish_error(std::string{"managed PTY waiter failed"});
        }
    }

    void publish_error(std::string message) noexcept {
        const std::lock_guard lock{state_mutex};
        publish_error_locked(std::move(message));
    }

    void publish_error_locked(std::string message) noexcept {
        try {
            error = std::move(message);
            finished = true;
            state_changed.notify_all();
        } catch (...) {
            finished = true;
            state_changed.notify_all();
        }
    }

    ::pid_t child = -1;
    managed_launch_binding binding;
    resource_limits limits;
    std::unique_ptr<linux_resource_lifecycle> lifecycle;
    std::unique_ptr<pty_session_channel> terminal;
    std::shared_ptr<refinement_transcript_evaluator> refinement_evaluator;
    std::unique_ptr<host_egress_bridge> egress;
    std::unique_ptr<linux_detail::seccomp_escape_monitor> seccomp_monitor;
    std::mutex state_mutex;
    std::condition_variable state_changed;
    bool finished = false;
    std::optional<resource_enforcement_receipt> receipt;
    std::optional<refinement_evaluation_receipt> refinement_receipt;
    std::string error;
    std::thread waiter;
};

auto make_default_spawner() -> std::unique_ptr<spawner> {
    return std::make_unique<linux_spawner>();
}

auto make_spawner(isolation_tier tier) -> std::expected<std::unique_ptr<spawner>, std::string> {
    switch (tier) {
    case isolation_tier::os_primitives:
        return make_default_spawner();
    case isolation_tier::microvm:
        return std::unexpected(std::string{"microvm isolation backend is not constructed yet"});
    }
    return std::unexpected(std::string{"unknown isolation tier"});
}

linux_detail::managed_pty_session::managed_pty_session(
    std::unique_ptr<implementation> state
) noexcept
    : state_{std::move(state)} {}

linux_detail::managed_pty_session::~managed_pty_session() {
    if (state_) {
        static_cast<void>(stop());
        static_cast<void>(wait());
    }
}

auto linux_detail::managed_pty_session::pid() const noexcept -> ::pid_t {
    return state_ ? state_->child : -1;
}

auto linux_detail::managed_pty_session::read(std::uint64_t cursor, std::size_t max_bytes) const
    -> std::expected<pty_transcript_read, std::string> {
    if (!state_) {
        return std::unexpected(std::string{"managed PTY session is empty"});
    }
    return state_->terminal->read(cursor, max_bytes);
}

auto linux_detail::managed_pty_session::wait_read(
    std::uint64_t cursor, std::size_t max_bytes, std::uint64_t timeout_ms
) -> std::expected<pty_transcript_read, std::string> {
    if (!state_) {
        return std::unexpected(std::string{"managed PTY session is empty"});
    }
    return state_->terminal->wait_read(cursor, max_bytes, timeout_ms);
}

auto linux_detail::managed_pty_session::write_input(std::string_view bytes)
    -> std::expected<void, std::string> {
    if (!state_) {
        return std::unexpected(std::string{"managed PTY session is empty"});
    }
    return state_->terminal->write_input(bytes);
}

auto linux_detail::managed_pty_session::resize(std::uint16_t rows, std::uint16_t columns)
    -> std::expected<void, std::string> {
    if (!state_) {
        return std::unexpected(std::string{"managed PTY session is empty"});
    }
    return state_->terminal->resize(rows, columns);
}

auto linux_detail::managed_pty_session::signal(pty_session_signal requested)
    -> std::expected<void, std::string> {
    if (!state_) {
        return std::unexpected(std::string{"managed PTY session is empty"});
    }
    return state_->terminal->signal(requested);
}

auto linux_detail::managed_pty_session::set_frozen(bool frozen)
    -> std::expected<void, std::string> {
    if (!state_) {
        return std::unexpected(std::string{"managed PTY session is empty"});
    }
    {
        const std::lock_guard lock{state_->state_mutex};
        if (state_->finished) {
            return std::unexpected(std::string{"session has finished"});
        }
    }
    return state_->lifecycle->set_frozen(frozen);
}

auto linux_detail::managed_pty_session::frozen() -> std::expected<bool, std::string> {
    if (!state_) {
        return std::unexpected(std::string{"managed PTY session is empty"});
    }
    return state_->lifecycle->frozen();
}

auto linux_detail::managed_pty_session::stop() -> std::expected<void, std::string> {
    if (!state_) {
        return std::unexpected(std::string{"managed PTY session is empty"});
    }
    {
        const std::lock_guard lock{state_->state_mutex};
        if (state_->finished) {
            return {};
        }
    }
    return state_->lifecycle->request_stop();
}

auto linux_detail::managed_pty_session::stop(const managed_session_stop_gate& before_stop)
    -> std::expected<void, std::string> {
    if (!state_) {
        return std::unexpected(std::string{"managed PTY session is empty"});
    }
    if (!before_stop) {
        return std::unexpected(std::string{"managed PTY stop gate is empty"});
    }
    const std::lock_guard lock{state_->state_mutex};
    if (state_->finished) {
        return {};
    }
    if (auto allowed = before_stop(); !allowed) {
        return std::unexpected(allowed.error());
    }
    return state_->lifecycle->request_stop();
}

auto linux_detail::managed_pty_session::wait()
    -> std::expected<resource_enforcement_receipt, std::string> {
    if (!state_) {
        return std::unexpected(std::string{"managed PTY session is empty"});
    }
    std::unique_lock lock{state_->state_mutex};
    state_->state_changed.wait(lock, [this] { return state_->finished; });
    if (!state_->receipt) {
        return std::unexpected(
            state_->error.empty() ? std::string{"managed PTY session failed"} : state_->error
        );
    }
    return *state_->receipt;
}

auto linux_detail::managed_pty_session::wait_refinement()
    -> std::expected<std::optional<refinement_evaluation_receipt>, std::string> {
    auto resource = wait();
    if (!resource) {
        return std::unexpected(resource.error());
    }
    const std::lock_guard state_lock{state_->state_mutex};
    return state_->refinement_receipt;
}

auto linux_detail::start_managed_pty_session(
    const profile& prof,
    const std::vector<std::string>& argv,
    const managed_launch_binding& expected_binding,
    std::unique_ptr<linux_resource_lifecycle> lifecycle,
    managed_pty_session_options options,
    const managed_session_start_gate& before_child_release,
    escape_event_observer on_escape
) -> std::expected<std::unique_ptr<managed_pty_session>, std::string> {
    if (!lifecycle || !before_child_release) {
        return std::unexpected(
            std::string{"managed PTY session lifecycle and child-release gate are required"}
        );
    }
    auto prepared =
        prepare_managed_launch(prof, argv, *lifecycle, expected_binding.controller_plan_digest);
    if (!prepared) {
        return std::unexpected(prepared.error());
    }
    if (prepared->binding != expected_binding) {
        return std::unexpected(std::string{"managed PTY session launch binding mismatch"});
    }
    const auto limits = lifecycle->limits();
    std::unique_ptr<managed_pty_session::implementation> state;
    try {
        state = std::make_unique<managed_pty_session::implementation>(
            -1, expected_binding, limits, std::move(lifecycle), nullptr
        );
    } catch (const std::bad_alloc&) {
        return std::unexpected(std::string{"allocate managed PTY session state"});
    }
    std::unique_ptr<managed_pty_session> session;
    try {
        session = std::unique_ptr<managed_pty_session>{new managed_pty_session{std::move(state)}};
    } catch (const std::bad_alloc&) {
        return std::unexpected(std::string{"allocate managed PTY session owner"});
    }
    auto child = launch_pty_child(
        prepared->checked_profile,
        prepared->argv,
        prepared->mounts,
        *session->state_->lifecycle,
        prepared->executable_mount.get(),
        options,
        before_child_release,
        std::move(on_escape)
    );
    if (!child) {
        session->state_->publish_error(child.error());
        return std::unexpected(child.error());
    }
    session->state_->child = child->pid;
    session->state_->terminal = std::move(child->terminal);
    session->state_->egress = std::move(child->egress);
    session->state_->seccomp_monitor = std::move(child->seccomp_monitor);
    session->state_->refinement_evaluator = std::move(options.refinement_evaluator);
    auto started = session->state_->start_waiter();
    if (!started) {
        static_cast<void>(session->state_->lifecycle->request_stop());
        auto status = wait_for_child(session->state_->child);
        static_cast<void>(session->state_->terminal->finish_draining());
        if (status) {
            static_cast<void>(session->state_->lifecycle->finish(*status, current_epoch_ms()));
        }
        session->state_->publish_error(started.error());
        return std::unexpected(started.error());
    }
    return session;
}

auto exec_contained(const profile& prof, const std::vector<std::string>& argv)
    -> std::expected<int, std::string> {
    return exec_contained(prof, argv, {});
}

auto exec_contained(
    const profile& prof, const std::vector<std::string>& argv, escape_event_observer on_escape
) -> std::expected<int, std::string> {
    return exec_contained(prof, argv, std::move(on_escape), default_stop_grace);
}

auto exec_contained(
    const profile& prof,
    const std::vector<std::string>& argv,
    escape_event_observer on_escape,
    std::chrono::milliseconds stop_grace
) -> std::expected<int, std::string> {
    if (stop_grace < min_stop_grace || stop_grace > max_stop_grace) {
        return std::unexpected(std::string{"stop grace must be between 0.1 and 60 seconds"});
    }
    if (argv.empty()) {
        return std::unexpected(std::string{"spawner: empty argv"});
    }
    if (!prof.immutable_files.empty() || !prof.reserved_entries.empty()) {
        return std::unexpected(
            std::string{"immutable files and reserved entries are unavailable on Linux"}
        );
    }
    auto checked = validate(prof);
    if (!checked) {
        return std::unexpected(std::string{"profile: "} + checked.error());
    }
    if (!checked->unix_socket_endpoints.empty()) {
        return std::unexpected(std::string{unix_sockets_unsupported_on_linux});
    }
    if (!checked->listen_ports.empty()) {
        return std::unexpected(std::string{listen_ports_unsupported_on_linux});
    }
    if (auto limits = require_resource_enforcement(*checked, linux_resource_capabilities());
        !limits) {
        return std::unexpected(limits.error());
    }
    std::vector<std::string> launch_argv = argv;
    auto program = resolve_program(*checked, launch_argv.front());
    if (!program) {
        return std::unexpected(program.error());
    }
    launch_argv.front() = std::move(*program);
    auto child = launch_passthrough_child(
        *checked, launch_argv, {}, nullptr, -1, false, nullptr, std::move(on_escape)
    );
    if (!child) {
        return std::unexpected(child.error());
    }
    return wait_for_passthrough_child(child->pid, stop_grace);
}

auto linux_detail::bind_managed_session(
    const profile& prof,
    const std::vector<std::string>& argv,
    const linux_resource_lifecycle& lifecycle,
    std::string_view controller_plan_digest
) -> std::expected<managed_launch_binding, std::string> {
    auto prepared = prepare_managed_launch(prof, argv, lifecycle, controller_plan_digest);
    if (!prepared) {
        return std::unexpected(prepared.error());
    }
    return std::move(prepared->binding);
}

auto linux_detail::exec_managed_session(
    const profile& prof,
    const std::vector<std::string>& argv,
    const managed_launch_binding& expected_binding,
    std::unique_ptr<linux_resource_lifecycle> lifecycle
) -> std::expected<resource_enforcement_receipt, std::string> {
    return exec_managed_session(
        prof, argv, expected_binding, std::move(lifecycle), managed_session_start_gate{}, {}
    );
}

auto linux_detail::exec_managed_session(
    const profile& prof,
    const std::vector<std::string>& argv,
    const managed_launch_binding& expected_binding,
    std::unique_ptr<linux_resource_lifecycle> lifecycle,
    const managed_session_start_gate& before_child_release,
    escape_event_observer on_escape
) -> std::expected<resource_enforcement_receipt, std::string> {
    if (!lifecycle) {
        return std::unexpected(std::string{"managed session lifecycle is required"});
    }
    auto prepared =
        prepare_managed_launch(prof, argv, *lifecycle, expected_binding.controller_plan_digest);
    if (!prepared) {
        return std::unexpected(prepared.error());
    }
    if (prepared->binding != expected_binding) {
        return std::unexpected(std::string{"managed session launch binding mismatch"});
    }
    const auto limits = lifecycle->limits();
    auto child = launch_passthrough_child(
        prepared->checked_profile,
        prepared->argv,
        prepared->mounts,
        lifecycle.get(),
        prepared->executable_mount.get(),
        true,
        &before_child_release,
        std::move(on_escape)
    );
    if (!child) {
        return std::unexpected(child.error());
    }
    auto status = wait_for_child(child->pid);
    if (!status) {
        return std::unexpected(status.error());
    }
    if (auto drained = child->output->finish_draining(); !drained) {
        static_cast<void>(
            lifecycle->monitor()->request_termination(resource_termination_cause::supervisor_error)
        );
    }
    auto terminal = lifecycle->finish(*status, current_epoch_ms());
    if (!terminal) {
        return std::unexpected(terminal.error());
    }
    return make_managed_receipt(limits, expected_binding, *terminal);
}

auto linux_detail::exec_managed_session_authenticated(
    const profile& prof,
    const std::vector<std::string>& argv,
    std::string_view session_id,
    const managed_launch_binding& expected_binding,
    std::unique_ptr<linux_resource_lifecycle> lifecycle,
    receipt_audit_producer& audit_producer,
    escape_event_observer on_escape
) -> std::expected<authenticated_resource_enforcement_receipt, std::string> {
    auto reservation = audit_producer.reserve_terminal();
    if (!reservation) {
        return std::unexpected(reservation.error());
    }
    auto receipt = exec_managed_session(
        prof,
        argv,
        expected_binding,
        std::move(lifecycle),
        managed_session_start_gate{},
        std::move(on_escape)
    );
    if (!receipt) {
        return std::unexpected(receipt.error());
    }
    return audit_producer.commit_terminal(
        std::move(*reservation), session_id, expected_binding.controller_plan_digest, *receipt
    );
}

} // namespace glove::container
