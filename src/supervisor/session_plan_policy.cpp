#include "glove/detail/identifier_grammar.hpp"
#include "glove/detail/unique_fd.hpp"
#include "glove/supervisor/session_plan.hpp"

#include "session_plan_launch_detail.hpp"

#include <fcntl.h>
#include <glaze/json.hpp>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace glove::supervisor {

namespace wire {

struct path_access_policy {
    std::string access;
    std::string materialization;
    std::string create_policy;
    std::string cleanup_policy;
    std::uint64_t max_bytes = 0;
};

struct path_alias_policy {
    std::string alias;
    std::string host_path;
    std::string target_path;
    std::uint64_t max_ttl_secs = 0;
    std::vector<path_access_policy> access;
};

struct runtime_template_policy {
    std::string runtime_template_id;
    std::string runtime_id;
    std::string adapter_command_digest;
    std::string sandbox_backend;
    std::vector<std::string> allowed_path_aliases;
    std::vector<std::string> allowed_projection_destinations;
    // Owner-local only: a remote session plan cannot select or override it.
    std::optional<native_harness_adoption_policy> adoption;
    std::optional<runtime_launch_template> launch;
};

struct library_projection_destination_policy {
    std::string alias;
    std::string target_path;
};

struct resource_profile_policy {
    std::string profile_id;
    std::uint64_t cpu_time_ms = 0;
    std::uint64_t memory_bytes = 0;
    std::uint32_t pids = 0;
    std::uint64_t wall_time_ms = 0;
    std::uint64_t disk_bytes = 0;
    std::uint64_t terminal_output_bytes = 0;

    [[nodiscard]] auto limits() const -> resource_limits {
        return resource_limits{
            .cpu_time_ms = cpu_time_ms,
            .memory_bytes = memory_bytes,
            .pids = pids,
            .wall_time_ms = wall_time_ms,
            .disk_bytes = disk_bytes,
            .terminal_output_bytes = terminal_output_bytes,
        };
    }
};

struct egress_target_policy {
    std::string host;
    std::uint16_t port = 443;
    bool allow_private = false;
};

struct egress_policy {
    std::string policy_id;
    std::vector<egress_target_policy> targets;
};

struct secret_mount_policy {
    std::string handle;
    std::string runtime_id;
    std::string source_path;
    std::string target_path;
};

struct session_plan_policy {
    std::uint8_t schema_version = 0;
    std::uint64_t revision = 0;
    std::uint64_t max_plan_ttl_ms = 0;
    std::vector<runtime_template_policy> runtime_templates;
    std::vector<path_alias_policy> path_aliases;
    std::vector<library_projection_destination_policy> library_projection_destinations;
    std::vector<resource_profile_policy> resource_profiles;
    std::vector<std::string> egress_policy_ids;
    std::vector<std::string> tool_policy_ids;
    std::vector<std::string> secret_handles;
    std::vector<egress_policy> egress_policies;
    std::vector<secret_mount_policy> secret_mounts;
};

} // namespace wire

namespace {

using glove::detail::unique_fd;
using session_plan_detail::complete_limits;
using session_plan_detail::contains;
using session_plan_detail::max_path_grants;
using session_plan_detail::parse_access;
using session_plan_detail::parse_backend;
using session_plan_detail::parse_materialization;
using session_plan_detail::path_within;
using session_plan_detail::valid_identifier;

constexpr glz::opts strict_read_options{.error_on_unknown_keys = true};
constexpr std::size_t max_policy_file_bytes = std::size_t{1024} * 1024U;
constexpr std::size_t max_runtime_templates = 64U;
constexpr std::size_t max_resource_profiles = 64U;
constexpr std::size_t max_policy_identifiers = 128U;
constexpr std::size_t max_projection_destinations = 128U;
constexpr std::size_t max_egress_targets = 128U;

auto valid_digest(std::string_view value) noexcept -> bool {
    return glove::detail::valid_hex_sha256(value);
}

auto system_error(std::string_view operation, int error_number = errno) -> std::string {
    return std::string{operation} + ": " +
           std::error_code{error_number, std::generic_category()}.message();
}

using session_plan_detail::codex_exec_managed_argument_offset;
using session_plan_detail::launch_template_encoder;
using session_plan_detail::max_launch_fields;
using session_plan_detail::path_within;

auto modification_time_matches(const struct stat& before, const struct stat& after) noexcept
    -> bool {
#if defined(__APPLE__)
    return before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec &&
           before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec;
#else
    return before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
           before.st_mtim.tv_nsec == after.st_mtim.tv_nsec;
#endif
}

auto change_time_matches(const struct stat& before, const struct stat& after) noexcept -> bool {
#if defined(__APPLE__)
    return before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec &&
           before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec;
#else
    return before.st_ctim.tv_sec == after.st_ctim.tv_sec &&
           before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
#endif
}

auto same_file(const struct stat& before, const struct stat& after) noexcept -> bool {
    return before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
           before.st_mode == after.st_mode && before.st_uid == after.st_uid &&
           before.st_nlink == after.st_nlink && before.st_size == after.st_size &&
           modification_time_matches(before, after) && change_time_matches(before, after);
}

auto load_policy_file(const std::filesystem::path& path)
    -> std::expected<std::string, std::string> {
    if (!path.is_absolute()) {
        return std::unexpected(std::string{"session policy path must be absolute"});
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
    const unique_fd descriptor{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (descriptor.get() < 0) {
        return std::unexpected(system_error("open session policy"));
    }

    struct stat before{};

    if (::fstat(descriptor.get(), &before) != 0) {
        return std::unexpected(system_error("inspect session policy"));
    }
    constexpr auto permission_mask = 0777U;
    constexpr auto owner_permissions = 0600U;
    const auto permissions = static_cast<unsigned int>(before.st_mode) & permission_mask;
    if (!S_ISREG(before.st_mode) || before.st_uid != ::geteuid() || before.st_nlink != 1 ||
        permissions != owner_permissions || before.st_size <= 0 ||
        static_cast<std::uint64_t>(before.st_size) > max_policy_file_bytes ||
        static_cast<std::uint64_t>(before.st_size) >
            static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
        return std::unexpected(
            std::string{"session policy must be a bounded owner-only single-link regular file"}
        );
    }
    std::string contents(static_cast<std::size_t>(before.st_size), '\0');
    std::size_t consumed = 0;
    while (consumed < contents.size()) {
        const auto read = ::pread(
            descriptor.get(),
            contents.data() + consumed,
            contents.size() - consumed,
            static_cast<off_t>(consumed)
        );
        if (read < 0 && errno == EINTR) {
            continue;
        }
        if (read <= 0) {
            return std::unexpected(
                read < 0 ? system_error("read session policy")
                         : std::string{"session policy ended unexpectedly"}
            );
        }
        consumed += static_cast<std::size_t>(read);
    }

    struct stat after{};

    if (::fstat(descriptor.get(), &after) != 0 || !same_file(before, after)) {
        return std::unexpected(std::string{"session policy changed while loading"});
    }
    return contents;
}

auto unique_identifiers(const std::vector<std::string>& values) -> bool {
    std::set<std::string> seen;
    return std::ranges::all_of(values, [&](const auto& value) {
        return valid_identifier(value) && seen.insert(value).second;
    });
}

auto parse_create_policy(std::string_view value) -> std::expected<path_create_policy, std::string> {
    if (value == "never") {
        return path_create_policy::never;
    }
    if (value == "empty_directory") {
        return path_create_policy::empty_directory;
    }
    if (value == "git_worktree") {
        return path_create_policy::git_worktree;
    }
    return std::unexpected(std::string{"unknown path create policy"});
}

auto parse_host_cleanup(std::string_view value) -> std::expected<path_cleanup_policy, std::string> {
    if (value == "retain") {
        return path_cleanup_policy::retain;
    }
    if (value == "remove") {
        return path_cleanup_policy::remove;
    }
    return std::unexpected(std::string{"unknown host path cleanup policy"});
}

auto valid_projection_destination_path(std::string_view raw) -> bool {
    const std::filesystem::path target{raw};
    if (!target.is_absolute() || target == target.root_path() ||
        target.lexically_normal() != target) {
        return false;
    }
    constexpr std::array<std::string_view, 6> reserved = {
        "/dev", "/proc", "/run", "/sys", "/tmp", "/var/tmp"
    };
    return std::ranges::none_of(reserved, [&](std::string_view candidate) {
        const std::filesystem::path reserved_path{candidate};
        return path_within(target, reserved_path) || path_within(reserved_path, target);
    });
}

auto valid_projection_destinations(
    const std::vector<library_projection_destination_policy>& destinations
) -> bool {
    if (destinations.size() > max_projection_destinations) {
        return false;
    }
    std::set<std::string> aliases;
    std::vector<std::filesystem::path> targets;
    targets.reserve(destinations.size());
    for (const auto& destination : destinations) {
        if (!valid_identifier(destination.alias) ||
            !valid_projection_destination_path(destination.target_path) ||
            !aliases.insert(destination.alias).second) {
            return false;
        }
        const std::filesystem::path target{destination.target_path};
        if (std::ranges::any_of(targets, [&](const auto& existing) {
                return path_within(target, existing) || path_within(existing, target);
            })) {
            return false;
        }
        targets.push_back(target);
    }
    return true;
}

auto validate_runtime_policy(const runtime_template_policy& runtime)
    -> std::expected<void, std::string> {
    if (!valid_identifier(runtime.runtime_template_id)) {
        return std::unexpected(std::string{"runtime_template_id is invalid"});
    }
    if (!valid_identifier(runtime.runtime_id)) {
        return std::unexpected(std::string{"runtime_id is invalid"});
    }
    if (!valid_digest(runtime.adapter_command_digest)) {
        return std::unexpected(std::string{"adapter_command_digest must be lowercase SHA-256"});
    }
    if (!unique_identifiers(runtime.allowed_path_aliases)) {
        return std::unexpected(
            std::string{"allowed_path_aliases must be canonical unique identifiers"}
        );
    }
    if (!unique_identifiers(runtime.allowed_projection_destinations)) {
        return std::unexpected(
            std::string{"allowed_projection_destinations must be canonical unique identifiers"}
        );
    }
    if (runtime.adoption) {
        if (auto valid = validate_native_harness_adoption_policy(*runtime.adoption); !valid) {
            return std::unexpected(valid.error());
        }
    }
    if (!runtime.launch) {
        return {};
    }
    if (!runtime.launch->runtime_discovery.empty() &&
        runtime.launch->runtime_discovery != runtime.runtime_id) {
        return std::unexpected(std::string{"launch.runtime_discovery must match runtime_id"});
    }
    auto digest = runtime_launch_template_digest(*runtime.launch);
    if (!digest) {
        return std::unexpected(digest.error());
    }
    if (*digest != runtime.adapter_command_digest) {
        return std::unexpected("adapter_command_digest mismatch: expected " + *digest);
    }
    return {};
}

auto valid_egress_policies(const session_plan_policy& policy) -> bool {
    if (policy.egress_policies.size() > max_policy_identifiers) {
        return false;
    }
    std::set<std::string> identifiers;
    for (const auto& egress : policy.egress_policies) {
        if (!valid_identifier(egress.policy_id) ||
            !contains(policy.egress_policy_ids, egress.policy_id) ||
            !identifiers.insert(egress.policy_id).second ||
            egress.targets.size() > max_egress_targets) {
            return false;
        }
        std::set<std::pair<std::string, std::uint16_t>> targets;
        for (const auto& target : egress.targets) {
            if (target.host.empty() || target.host.size() > 253U || target.port == 0 ||
                target.host.find('\0') != std::string::npos ||
                std::ranges::any_of(
                    target.host, [](unsigned char byte) { return byte <= 0x20U || byte == 0x7fU; }
                ) ||
                !targets.emplace(target.host, target.port).second) {
                return false;
            }
        }
    }
    return true;
}

auto valid_secret_mounts(const session_plan_policy& policy) -> bool {
    if (policy.secret_mounts.size() > max_policy_identifiers) {
        return false;
    }
    std::set<std::string> handles;
    std::set<std::pair<std::string, std::string>> targets;
    const std::filesystem::path managed_home{"/home/agent"};
    for (const auto& secret : policy.secret_mounts) {
        const std::filesystem::path source{secret.source_path};
        const std::filesystem::path target{secret.target_path};
        const bool runtime_exists =
            std::ranges::any_of(policy.runtime_templates, [&](const auto& runtime) {
                return runtime.runtime_id == secret.runtime_id;
            });
        if (!valid_identifier(secret.handle) || secret.handle.size() > 120U ||
            !valid_identifier(secret.runtime_id) ||
            !contains(policy.secret_handles, secret.handle) || !runtime_exists ||
            !source.is_absolute() || source == source.root_path() ||
            source.lexically_normal() != source || !target.is_absolute() ||
            target.lexically_normal() != target || target == managed_home ||
            !path_within(target, managed_home) || !handles.insert(secret.handle).second ||
            !targets.emplace(secret.runtime_id, secret.target_path).second) {
            return false;
        }
    }
    return true;
}

} // namespace

auto session_plan_validator::load(
    const std::filesystem::path& policy_path,
    std::shared_ptr<const path_exposure_registry> exposures
) -> result<session_plan_validator> {
    auto contents = load_policy_file(policy_path);
    if (!contents) {
        return std::unexpected(contents.error());
    }
    wire::session_plan_policy encoded;
    if (const auto error = glz::read<strict_read_options>(encoded, *contents); error) {
        return std::unexpected(
            std::string{"invalid session policy JSON: "} + glz::format_error(error, *contents)
        );
    }
    if (encoded.schema_version != 1) {
        return std::unexpected(
            "schema_version must be 1, got " + std::to_string(encoded.schema_version)
        );
    }
    if (encoded.runtime_templates.empty() ||
        encoded.runtime_templates.size() > max_runtime_templates || encoded.path_aliases.empty() ||
        encoded.path_aliases.size() > max_path_grants || encoded.resource_profiles.empty() ||
        encoded.resource_profiles.size() > max_resource_profiles ||
        encoded.library_projection_destinations.size() > max_projection_destinations ||
        encoded.egress_policy_ids.size() > max_policy_identifiers ||
        encoded.tool_policy_ids.size() > max_policy_identifiers ||
        encoded.secret_handles.size() > max_policy_identifiers ||
        encoded.egress_policies.size() > max_policy_identifiers ||
        encoded.secret_mounts.size() > max_policy_identifiers) {
        return std::unexpected(std::string{"session policy collection exceeds its bound"});
    }

    std::vector<runtime_template_policy> runtimes;
    runtimes.reserve(encoded.runtime_templates.size());
    for (auto& runtime : encoded.runtime_templates) {
        auto backend = parse_backend(runtime.sandbox_backend);
        if (!backend) {
            return std::unexpected(backend.error());
        }
        runtimes.push_back(
            runtime_template_policy{
                .runtime_template_id = std::move(runtime.runtime_template_id),
                .runtime_id = std::move(runtime.runtime_id),
                .adapter_command_digest = std::move(runtime.adapter_command_digest),
                .backend = *backend,
                .allowed_path_aliases = std::move(runtime.allowed_path_aliases),
                .allowed_projection_destinations =
                    std::move(runtime.allowed_projection_destinations),
                .launch = std::exchange(runtime.launch, std::nullopt),
                .adoption = runtime.adoption,
            }
        );
    }

    std::vector<path_alias_policy> paths;
    paths.reserve(encoded.path_aliases.size());
    for (auto& path : encoded.path_aliases) {
        std::vector<path_access_policy> access;
        access.reserve(path.access.size());
        for (auto& mode : path.access) {
            auto access_mode = parse_access(mode.access);
            auto materialization = parse_materialization(mode.materialization);
            auto create_policy = parse_create_policy(mode.create_policy);
            auto cleanup_policy = parse_host_cleanup(mode.cleanup_policy);
            if (!access_mode || !materialization || !create_policy || !cleanup_policy) {
                return std::unexpected(std::string{"invalid host path access policy"});
            }
            access.push_back(
                path_access_policy{
                    .access = *access_mode,
                    .materialization = *materialization,
                    .create_policy = *create_policy,
                    .cleanup_policy = *cleanup_policy,
                    .max_bytes = mode.max_bytes,
                }
            );
        }
        paths.push_back(
            path_alias_policy{
                .alias = std::move(path.alias),
                .host_path = std::move(path.host_path),
                .target_path = std::move(path.target_path),
                .max_ttl_secs = path.max_ttl_secs,
                .access = std::move(access),
            }
        );
    }
    auto path_registry = path_alias_registry::build(std::move(paths));
    if (!path_registry) {
        return std::unexpected(path_registry.error());
    }
    std::vector<library_projection_destination_policy> projection_destinations;
    projection_destinations.reserve(encoded.library_projection_destinations.size());
    for (auto& destination : encoded.library_projection_destinations) {
        projection_destinations.push_back({
            .alias = std::move(destination.alias),
            .target_path = std::move(destination.target_path),
        });
    }
    std::set<std::string> resource_profile_ids;
    std::vector<resource_limits> resource_profiles;
    resource_profiles.reserve(encoded.resource_profiles.size());
    for (const auto& profile : encoded.resource_profiles) {
        auto limits = profile.limits();
        if (!valid_identifier(profile.profile_id) ||
            !resource_profile_ids.insert(profile.profile_id).second || !complete_limits(limits) ||
            std::ranges::find(resource_profiles, limits) != resource_profiles.end()) {
            return std::unexpected(std::string{"session plan resource policy is invalid"});
        }
        resource_profiles.push_back(limits);
    }
    std::vector<egress_policy> egress_policies;
    egress_policies.reserve(encoded.egress_policies.size());
    for (auto& egress : encoded.egress_policies) {
        std::vector<egress_target_policy> targets;
        targets.reserve(egress.targets.size());
        for (auto& target : egress.targets) {
            targets.push_back({
                .host = std::move(target.host),
                .port = target.port,
                .allow_private = target.allow_private,
            });
        }
        egress_policies.push_back({
            .policy_id = std::move(egress.policy_id),
            .targets = std::move(targets),
        });
    }
    std::vector<secret_mount_policy> secret_mounts;
    secret_mounts.reserve(encoded.secret_mounts.size());
    for (auto& secret : encoded.secret_mounts) {
        secret_mounts.push_back({
            .handle = std::move(secret.handle),
            .runtime_id = std::move(secret.runtime_id),
            .source_path = std::move(secret.source_path),
            .target_path = std::move(secret.target_path),
        });
    }
    return build(
        session_plan_policy{
            .revision = encoded.revision,
            .max_plan_ttl_ms = encoded.max_plan_ttl_ms,
            .runtime_templates = std::move(runtimes),
            .library_projection_destinations = std::move(projection_destinations),
            .resource_profiles = std::move(resource_profiles),
            .egress_policy_ids = std::move(encoded.egress_policy_ids),
            .tool_policy_ids = std::move(encoded.tool_policy_ids),
            .secret_handles = std::move(encoded.secret_handles),
            .egress_policies = std::move(egress_policies),
            .secret_mounts = std::move(secret_mounts),
        },
        std::move(*path_registry),
        std::move(exposures)
    );
}

auto session_plan_validator::build(
    session_plan_policy policy,
    path_alias_registry paths,
    std::shared_ptr<const path_exposure_registry> exposures
) -> result<session_plan_validator> {
    if (policy.revision == 0 || policy.max_plan_ttl_ms == 0 || policy.runtime_templates.empty() ||
        policy.runtime_templates.size() > max_runtime_templates || paths.size() == 0 ||
        paths.size() > max_path_grants || policy.resource_profiles.empty() ||
        policy.resource_profiles.size() > max_resource_profiles ||
        policy.egress_policy_ids.size() > max_policy_identifiers ||
        policy.tool_policy_ids.size() > max_policy_identifiers ||
        policy.secret_handles.size() > max_policy_identifiers ||
        !valid_projection_destinations(policy.library_projection_destinations) ||
        !unique_identifiers(policy.egress_policy_ids) ||
        !unique_identifiers(policy.tool_policy_ids) || !unique_identifiers(policy.secret_handles) ||
        !valid_egress_policies(policy) || !valid_secret_mounts(policy)) {
        return std::unexpected(std::string{"session plan policy is incomplete"});
    }

    std::set<std::string> runtime_templates;
    for (std::size_t index = 0; index < policy.runtime_templates.size(); ++index) {
        const auto& runtime = policy.runtime_templates[index];
        if (auto valid = validate_runtime_policy(runtime); !valid) {
            return std::unexpected(
                "runtime_templates[" + std::to_string(index) + "]: " + valid.error()
            );
        }
        if (std::ranges::any_of(runtime.allowed_projection_destinations, [&](const auto& alias) {
                return std::ranges::none_of(
                    policy.library_projection_destinations,
                    [&](const auto& destination) { return destination.alias == alias; }
                );
            })) {
            return std::unexpected(
                "runtime_templates[" + std::to_string(index) +
                "].allowed_projection_destinations contains an unknown alias"
            );
        }
        if (!runtime_templates.insert(runtime.runtime_template_id).second) {
            return std::unexpected(
                "runtime_templates[" + std::to_string(index) + "].runtime_template_id is duplicated"
            );
        }
    }

    for (std::size_t index = 0; index < policy.resource_profiles.size(); ++index) {
        const auto& profile = policy.resource_profiles[index];
        const bool plan_outlives_sandbox =
            profile.wall_time_ms <= std::numeric_limits<std::uint64_t>::max() - 1'000U &&
            policy.max_plan_ttl_ms >= profile.wall_time_ms + 1'000U;
        if (!complete_limits(profile) || !plan_outlives_sandbox ||
            std::ranges::find(
                policy.resource_profiles.begin(),
                policy.resource_profiles.begin() + static_cast<std::ptrdiff_t>(index),
                profile
            ) != policy.resource_profiles.begin() + static_cast<std::ptrdiff_t>(index)) {
            return std::unexpected(
                plan_outlives_sandbox
                    ? std::string{"session plan resource policy is invalid"}
                    : std::string{
                          "session plan policy TTL must outlive every sandbox wall limit by at "
                          "least one second"
                      }
            );
        }
    }

    session_plan_validator validator;
    validator.policy_ = std::move(policy);
    validator.paths_ = std::move(paths);
    validator.exposures_ = std::move(exposures);
    return validator;
}

} // namespace glove::supervisor
