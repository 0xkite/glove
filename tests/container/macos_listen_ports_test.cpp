// Guest-owned loopback listen ports on macOS: the generated SBPL grants bind,
// accept and connect on each exact 127.0.0.1 port, and a live sandbox can run
// a server and a client on a listed port but not on any unlisted port. SBPL
// cannot refuse a wildcard bind of a listed port (see profile::listen_ports),
// so that case is documented, not tested as refused.

#include "glove/container/profile.hpp"
#include "glove/container/spawner.hpp"

#include "macos/launch_command.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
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

// A currently free 127.0.0.1 TCP port (bound, read back, then released).
auto free_port() -> std::uint16_t {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0;
    }
    ::sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::socklen_t length = sizeof(address);
    std::uint16_t port = 0;
    if (::bind(fd, reinterpret_cast<::sockaddr*>(&address), sizeof(address)) == 0 &&
        ::getsockname(fd, reinterpret_cast<::sockaddr*>(&address), &length) == 0) {
        port = ntohs(address.sin_port);
    }
    ::close(fd);
    return port;
}

auto count_of(std::string_view text, std::string_view needle) -> std::size_t {
    std::size_t count = 0;
    for (auto pos = text.find(needle); pos != std::string_view::npos;
         pos = text.find(needle, pos + needle.size())) {
        ++count;
    }
    return count;
}

auto rule_for(std::string_view operation, std::string_view side, std::uint16_t port)
    -> std::string {
    return "(allow " + std::string{operation} + " (require-all (" + std::string{side} +
           " tcp \"localhost:" + std::to_string(port) + "\") (socket-domain AF_INET)))\n";
}

// Inside one sandbox: start `nc -l <host> <listen>` and connect to 127.0.0.1:<connect>.
// Exit status is the client's.
auto serve_and_connect(
    const profile& prof, std::string_view host, std::uint16_t listen, std::uint16_t connect
) -> std::optional<int> {
    const std::string script =
        "/usr/bin/nc -l " + std::string{host} + " " + std::to_string(listen) +
        " >/dev/null 2>&1 & sleep 0.5; echo ping | /usr/bin/nc -w 2 "
        "127.0.0.1 " +
        std::to_string(connect) + "; status=$?; kill $! 2>/dev/null; " + "exit $status";
    auto code = glove::container::exec_contained(prof, {"/bin/sh", "-c", script});
    if (!code) {
        std::fprintf(stderr, "exec sh: %s\n", code.error().c_str());
        return std::nullopt;
    }
    return *code;
}

auto run() -> int {
    // SBPL generation: three rules per port, none without listen ports.
    {
        profile none;
        const auto base = prepare_launch_command(none, {"/usr/bin/true"});
        REQUIRE(base.has_value());
        REQUIRE(count_of(base->arguments.at(2), "(allow network-bind") == 0);
        REQUIRE(count_of(base->arguments.at(2), "(allow network-inbound") == 0);

        profile two;
        two.listen_ports = {18201, 18200};
        const auto with_two = prepare_launch_command(two, {"/usr/bin/true"});
        REQUIRE(with_two.has_value());
        const std::string_view text = with_two->arguments.at(2);
        for (const std::uint16_t port : {std::uint16_t{18200}, std::uint16_t{18201}}) {
            REQUIRE(text.contains(rule_for("network-bind", "local", port)));
            REQUIRE(text.contains(rule_for("network-inbound", "local", port)));
            REQUIRE(text.contains(rule_for("network-outbound", "remote", port)));
        }
        REQUIRE(count_of(text, "(allow network-bind") == 2);
        REQUIRE(count_of(text, "(allow network-inbound") == 2);
        REQUIRE(!text.contains("localhost:*"));
    }

    const std::uint16_t listed = free_port();
    std::uint16_t unlisted = free_port();
    while (unlisted == listed) {
        unlisted = free_port();
    }
    REQUIRE(listed != 0 && unlisted != 0);

    profile granted;
    granted.listen_ports = {listed};
    // A server and a client in one sandbox on the listed port.
    REQUIRE(serve_and_connect(granted, "127.0.0.1", listed, listed) == 0);
    // An unlisted port can be neither bound nor reached.
    REQUIRE(serve_and_connect(granted, "127.0.0.1", unlisted, unlisted).value_or(0) != 0);

    // Without the grant the sandbox cannot serve itself at all.
    profile none;
    REQUIRE(serve_and_connect(none, "127.0.0.1", listed, listed).value_or(0) != 0);
    return 0;
}

} // namespace

auto main() -> int {
    return run();
}
