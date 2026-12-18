#pragma once

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace glove::container {

// One host path exposed to the contained agent. Paths are canonicalised before
// launch. A rule grants read access and, only when requested, write access.
// Everything not covered by a rule or the platform's fixed runtime surface is
// denied by the OS sandbox.
struct fs_rule {
    std::string path;
    bool writable = false;
};

// A missing direct child of an explicit writable directory, reserved by an
// adapter before launch. Native enforcement blocks case aliases and creation;
// an already present file, directory or symlink is rejected rather than imported.
struct reserved_entry {
    std::string parent;
    std::string name;
};

// Linux has no bridge for plain service ports yet, so its spawners refuse a
// non-empty `profile::service_ports` with this message before launch.
inline constexpr std::string_view service_ports_unsupported_on_linux =
    "service ports are not supported on Linux yet";

// Linux has no generic Unix-socket allow-list in managed/clone launches yet,
// so its spawners refuse a non-empty `profile::unix_socket_endpoints` before launch.
inline constexpr std::string_view unix_sockets_unsupported_on_linux =
    "unix socket endpoints are not supported on Linux yet";

// Linux launches already isolate loopback in a network namespace, where
// `allow_loopback_listen` grants private listeners; fixed listen ports are a
// macOS grant, so Linux spawners refuse a non-empty `profile::listen_ports`.
inline constexpr std::string_view listen_ports_unsupported_on_linux =
    "listen ports are not supported on Linux; use --allow-loopback-listen";

struct proxy_settings {
    std::uint16_t port = 0;
    // Credential-bearing loopback URL injected into the standard proxy
    // variables. The proxy rejects requests without its per-run credential.
    std::string url;
};

// A plain (non-CONNECT) IPv4 host-loopback TCP reverse endpoint. Linux forwards
// it through the egress bridge; macOS permits the exact loopback port in SBPL.
// Unlike `proxy_settings`, no proxy environment variable is derived from it;
// callers name it explicitly.
struct bridge_endpoint_settings {
    std::uint16_t port = 0;

    auto operator==(const bridge_endpoint_settings&) const -> bool = default;
};

// Hard limits required by an external session planner. Supplying this block
// is an all-or-nothing request: a platform spawner must prove it enforces all
// six limits before it may launch the process.
struct resource_limits {
    std::uint64_t cpu_time_ms = 0;
    std::uint64_t memory_bytes = 0;
    std::uint32_t pids = 0;
    std::uint64_t wall_time_ms = 0;
    std::uint64_t disk_bytes = 0;
    std::uint64_t terminal_output_bytes = 0;

    auto operator==(const resource_limits&) const -> bool = default;
};

enum class enforcement_mechanism : std::uint8_t {
    unavailable,
    rlimit,
    cgroup_v2,
    watchdog,
    filesystem_quota,
    byte_counter,
};

// Observable capability report owned by a concrete platform spawner. A
// non-unavailable value means that mechanism is installed for the child and
// can be represented in an enforcement receipt.
struct resource_enforcement_capabilities {
    enforcement_mechanism cpu_time = enforcement_mechanism::unavailable;
    enforcement_mechanism memory = enforcement_mechanism::unavailable;
    enforcement_mechanism pids = enforcement_mechanism::unavailable;
    enforcement_mechanism wall_time = enforcement_mechanism::unavailable;
    enforcement_mechanism disk = enforcement_mechanism::unavailable;
    enforcement_mechanism terminal_output = enforcement_mechanism::unavailable;
    // Zero means no receipt support. Version 1 records configured limits,
    // mechanisms, observed usage, termination cause, and backend identity.
    std::uint8_t receipt_schema_version = 0;

    [[nodiscard]] auto complete() const noexcept -> bool;
    auto operator==(const resource_enforcement_capabilities&) const -> bool = default;
};

enum class resource_termination_cause : std::uint8_t {
    exited,
    signaled,
    cpu_time_limit,
    memory_limit,
    pid_limit,
    wall_time_limit,
    disk_limit,
    terminal_output_limit,
    supervisor_error,
};

enum class sandbox_backend : std::uint8_t {
    linux_production,
    remote_linux_container,
    apple_container,
    macos_experimental,
};

// Names the authority behind receipt observations. A trusted remote claim is
// structurally checked and locally authenticated, but is not local proof of
// kernel or container enforcement.
enum class receipt_observation_authority : std::uint8_t {
    local_enforcement,
    trusted_remote_claim,
};

// High-water/aggregate observations captured by the enforcing backend. These
// values are evidence, not a replacement for kernel enforcement events: a
// cgroup or watchdog may terminate between sampling intervals.
struct resource_usage {
    std::uint64_t cpu_time_ms = 0;
    std::uint64_t peak_memory_bytes = 0;
    std::uint32_t peak_pids = 0;
    std::uint64_t wall_time_ms = 0;
    std::uint64_t disk_bytes = 0;
    std::uint64_t terminal_output_bytes = 0;

    auto operator==(const resource_usage&) const -> bool = default;
};

// Redacted evidence for one exact Sage library object projected into the
// sandbox. Host source paths are deliberately absent.
struct library_projection_receipt {
    std::string projection_id;
    std::string destination_alias;
    std::string target_path;
    std::string content_digest;

    auto operator==(const library_projection_receipt&) const -> bool = default;
};

// Redacted evidence for one retained, isolated workspace finalized at session
// exit. The manifest digest commits to the bounded path-level consequences;
// no host path or protected-root identifier is present.
struct retained_change_receipt {
    std::string exposure_id;
    std::uint64_t generation = 0;
    std::string scope_digest;
    std::string source_identity_digest;
    std::string baseline_tree_digest;
    std::string staged_tree_digest;
    std::string manifest_digest;
    std::uint64_t created = 0;
    std::uint64_t modified = 0;
    std::uint64_t renamed = 0;
    std::uint64_t removed = 0;
    std::uint64_t before_bytes = 0;
    std::uint64_t after_bytes = 0;

    auto operator==(const retained_change_receipt&) const -> bool = default;
};

// Version-1 receipt returned only after a mandatory-limit process reaches a
// terminal state. The profile digest binds the receipt to the immutable launch
// profile; the configured limits and mechanisms prevent a caller from treating
// a partial or differently configured sandbox as equivalent.
struct resource_enforcement_receipt {
    std::uint8_t schema_version = 0;
    std::string profile_digest;
    sandbox_backend backend = sandbox_backend::macos_experimental;
    std::string backend_id;
    receipt_observation_authority observation_authority =
        receipt_observation_authority::local_enforcement;
    bool independently_verified = true;
    resource_limits configured_limits;
    resource_enforcement_capabilities mechanisms;
    resource_usage observed;
    resource_termination_cause termination_cause = resource_termination_cause::supervisor_error;
    std::optional<int> exit_code;
    std::uint64_t started_at_ms = 0;
    std::uint64_t finished_at_ms = 0;
    std::vector<library_projection_receipt> library_projections;
    std::vector<retained_change_receipt> retained_changes;

    auto operator==(const resource_enforcement_receipt&) const -> bool = default;
};

// Declarative, fail-closed description of the contained process. This type
// deliberately contains no "full access" mode and no advisory fields: every
// option below is enforced by both platform spawners or rejected at launch.
struct profile {
    std::vector<fs_rule> filesystem;

    // Immutable harness runtime files derived only from an executor-owned
    // runtime template. Managed-session binding rejects ordinary filesystem
    // grants and accepts this read-only surface separately.
    std::vector<fs_rule> runtime_filesystem;

    // Absolute paths of symlinks in the user's spelling of filesystem /
    // runtime_filesystem grants. These are granted file-read-metadata only, so
    // path resolution through them works; they are never granted read of content.
    // Filled by validate().
    std::vector<std::string> link_spellings;

    // Existing canonical single-link files in exact writable private-directory
    // grants. Reads and adjacent lock creation remain permitted; file mutation
    // and replacement, and renaming/removing their grant roots, are denied.
    // Backends without this construction reject these fields at launch.
    std::vector<std::string> immutable_files;
    std::vector<reserved_entry> reserved_entries;

    // Complete environment inherited by the agent, expressed as NAME=VALUE.
    // The host environment is never copied implicitly.
    std::vector<std::string> environment;

    std::optional<std::string> home_dir;
    // A private home derived by a managed runtime adapter, never a general
    // filesystem grant. Linux managed binding admits it only when the exact
    // lifecycle mount proves a supported adapter context.
    std::optional<std::string> managed_home_dir;
    std::optional<std::string> temp_dir;
    std::optional<std::string> work_dir;

    // Set only by the runner after starting the authenticated egress proxy.
    std::optional<proxy_settings> proxy;

    // Set only by the runner after starting a plain host-loopback reverse
    // endpoint (for example the mediated credential proxy). Linux bridges it
    // into private loopback; macOS grants only 127.0.0.1 TCP at this port.
    // No proxy environment variables are injected: the agent reaches the
    // endpoint through an explicit base URL. Mutually exclusive with `proxy`, which
    // enforces the rule that a credentialed upstream is never also reachable
    // over a raw CONNECT tunnel.
    std::optional<bridge_endpoint_settings> bridge_endpoint;

    // Plain host-loopback TCP services the guest may connect to. They carry no
    // credential, so they are independent of `proxy` and of the credentialed
    // `bridge_endpoint`. validate() sorts and deduplicates them and refuses a
    // zero port, more than 16 ports, and the bridge or proxy port. macOS grants
    // each exact 127.0.0.1 TCP port in SBPL; Linux refuses a non-empty list.
    std::vector<std::uint16_t> service_ports;

    // Exact 127.0.0.1 TCP ports the guest may bind, accept on and connect to,
    // for a guest that runs its own local server and client (for example
    // `opencode serve --port N` plus `opencode run --server`). macOS has no
    // private loopback, so such a listener is reachable from host loopback
    // too. SBPL's only host forms are `*` and `localhost`, and `localhost`
    // also admits a wildcard (0.0.0.0) bind of the same port, so a guest that
    // binds the wildcard is reachable from the network as well: the guest's
    // server must bind 127.0.0.1 and authenticate. No other port and no IPv6
    // bind is granted.
    // validate() sorts and deduplicates them and refuses a zero port, more
    // than 16 ports, and the bridge, proxy or a service port.
    std::vector<std::uint16_t> listen_ports;

    // When present, launch is rejected unless the selected spawner reports
    // complete enforcement and observable receipts for every limit.
    std::optional<resource_limits> required_limits;

    // Permit private-loopback socket binding/listening/accepting inside the
    // isolated network namespace (e.g. for agent runtimes like agy that bind
    // 127.0.0.1:0). Does not grant external network egress.
    bool allow_loopback_listen = false;

    // A Unix-domain socket the guest must be able to connect() to, such as the
    // mediated MCP bridge. connect() on a Unix socket is a network-outbound
    // operation, not a file read, so a broker needs its own path-filtered
    // allow. validate() stores the canonical form because profile rule strings
    // are matched against the resolved path and are never normalized.
    std::optional<std::string> unix_socket_endpoint;

    // Additional Unix-domain sockets the guest may connect() to (macOS SBPL
    // grants each exact canonical socket path; Linux refuses a non-empty list).
    std::vector<std::string> unix_socket_endpoints;

    // Opt-in host system services, by name from the vetted catalog in
    // system_services.hpp. Empty by default: a launch exposes none. validate()
    // refuses names not in the catalog (raw platform names included), then
    // deduplicates and sorts. macOS grants the mach-lookup names and read-only
    // paths each selected entry lists; Linux accepts the names and enforces
    // nothing for them.
    std::vector<std::string> system_services;

    // Derived by validate() from the selected services: their canonical read
    // paths. Recomputed from the catalog; never trusted from the caller.
    std::vector<std::string> system_service_read_paths;

    // How the Linux seccomp escape-surface tripwire responds to explicit
    // escape/kernel-mutation syscalls (bpf, unshare, setns, mount API,
    // open_by_handle_at, pidfd_getfd, kexec, TIOCSTI, ...). Default
    // (`terminate_container`) traps via SECCOMP_RET_USER_NOTIF, logs the
    // syscall, and immediately shuts down the container.
    enum class seccomp_escape_policy : std::uint8_t {
        terminate_container,
        deny_errno,
    };
    seccomp_escape_policy escape_policy = seccomp_escape_policy::terminate_container;

    // Set only by the runner after it started denial telemetry. macOS gives
    // every deny rule this tag instead of a fresh one; other backends ignore
    // it. 32 lowercase hex characters. Not a secret from the contained
    // process, which can read it.
    std::optional<std::string> denial_tag;
};

// Validate and canonicalise a profile. Invalid, overlapping, contradictory,
// or root-wide grants are rejected before a sandbox process is started.
auto validate(const profile& p) -> std::expected<profile, std::string>;

// Paths of every filesystem rule, runtime_filesystem rule and
// system_service_read_paths entry, in that order.
[[nodiscard]] auto exposed_grant_paths(const profile& p) -> std::vector<std::string>;

// Verify that a validated profile can be enforced by a platform capability
// report. This check is intentionally separate from structural validation so
// profiles can be planned and inspected on machines that cannot run them.
auto require_resource_enforcement(
    const profile& p, const resource_enforcement_capabilities& capabilities
) -> std::expected<void, std::string>;

// Validate a terminal receipt against the exact launch inputs. This verifies
// structure and binding; receipt authenticity belongs to the supervisor's
// audit-chain/signature layer.
auto validate_resource_enforcement_receipt(
    const resource_enforcement_receipt& receipt,
    const resource_limits& expected_limits,
    const resource_enforcement_capabilities& expected_capabilities,
    sandbox_backend expected_backend,
    std::string_view expected_profile_digest
) -> std::expected<void, std::string>;

// Remote claims use the same bounded shape for audit transport, but never pass
// through the local enforcement validator above.
auto validate_trusted_remote_resource_claim(
    const resource_enforcement_receipt& receipt,
    const resource_limits& expected_limits,
    std::string_view expected_profile_digest
) -> std::expected<void, std::string>;

} // namespace glove::container
