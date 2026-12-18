// A granted Unix-domain socket on macOS: the guest may stat() the socket node
// (clients check it before connect()) as well as connect() to it, but not stat
// a sibling in the same ungranted directory, and nothing without the grant.

#include "glove/container/profile.hpp"
#include "glove/container/spawner.hpp"

#include "macos/launch_command.hpp"

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace {

#define REQUIRE(cond)                                                                              \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "REQUIRE failed: %s @ %s:%d\n", #cond, __FILE__, __LINE__);       \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

using glove::container::profile;
using glove::container::macos_detail::prepare_launch_command;

struct unix_listener {
    int fd = -1;

    explicit unix_listener(const std::string& path) {
        fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        ::sockaddr_un address{};
        address.sun_family = AF_UNIX;
        if (fd < 0 || path.size() >= sizeof(address.sun_path)) {
            return;
        }
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        if (::bind(fd, reinterpret_cast<::sockaddr*>(&address), sizeof(address)) != 0 ||
            ::listen(fd, 4) != 0) {
            ::close(fd);
            fd = -1;
        }
    }

    unix_listener(const unix_listener&) = delete;
    auto operator=(const unix_listener&) -> unix_listener& = delete;

    ~unix_listener() {
        if (fd >= 0) {
            ::close(fd);
        }
    }
};

// Exit status of `test -S <path>` (a stat) inside the sandbox.
auto stat_socket(const profile& prof, const std::string& path) -> std::optional<int> {
    auto code = glove::container::exec_contained(prof, {"/bin/test", "-S", path});
    if (!code) {
        std::fprintf(stderr, "exec test: %s\n", code.error().c_str());
        return std::nullopt;
    }
    return *code;
}

auto run() -> int {
    char templ[] = "/private/tmp/glove-uss-XXXXXX";
    const char* made = ::mkdtemp(templ);
    REQUIRE(made != nullptr);
    const std::filesystem::path dir{made};
    const std::string granted = (dir / "g.sock").string();
    const std::string sibling = (dir / "s.sock").string();
    int status = 0;
    {
        unix_listener granted_listener{granted};
        unix_listener sibling_listener{sibling};
        if (granted_listener.fd < 0 || sibling_listener.fd < 0) {
            status = 1;
        } else {
            // SBPL: the metadata grant names exactly the socket node.
            profile p;
            p.unix_socket_endpoints = {granted};
            const auto cmd = prepare_launch_command(p, {"/usr/bin/true"});
            status =
                cmd.has_value() && std::string_view{cmd->arguments.at(2)}.contains(
                                       "(allow file-read-metadata (literal \"" + granted + "\"))\n"
                                   )
                    ? 0
                    : 1;
            if (status == 0) {
                status = stat_socket(p, granted) == 0 ? 0 : 1;
            }
            if (status == 0) {
                status = stat_socket(p, sibling).value_or(0) != 0 ? 0 : 1;
            }
            if (status == 0) {
                const profile none;
                status = stat_socket(none, granted).value_or(0) != 0 ? 0 : 1;
            }
        }
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    REQUIRE(status == 0);
    return 0;
}

} // namespace

auto main() -> int {
    return run();
}
