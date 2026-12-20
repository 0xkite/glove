#include "glove/supervisor/session_plan.hpp"

#include "glove/container/digest.hpp"
#include "glove/container/refinement_protocol.hpp"
#include "glove/detail/identifier_grammar.hpp"
#include "glove/detail/unique_fd.hpp"
#include "glove/supervisor/native_skill_runtime_adapter.hpp"

#include "../container/receipt_json.hpp"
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
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <iterator>
#include <limits>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace glove::supervisor {

namespace wire {

struct path_grant {
    std::string alias;
    std::string access;
    std::string materialization;
    std::uint64_t max_bytes = 0;
    std::uint64_t ttl_secs = 0;
    std::string cleanup_policy;
};

struct path_exposure_grant {
    std::string exposure_id;
    std::uint64_t generation = 0;
    std::string scope_digest;
    std::string access;
    std::string materialization;
    std::uint64_t max_bytes = 0;
    std::uint64_t ttl_secs = 0;
    std::string cleanup_policy;
};

struct library_projection {
    std::string projection_id;
    std::string content_digest;
    std::string destination_alias;
};

struct session_plan {
    std::uint8_t schema_version = 0;
    std::string runtime_id;
    std::string runtime_template_id;
    std::string adapter_command_digest;
    std::string sandbox_backend;
    std::string egress_policy_id;
    std::string tool_policy_id;
    std::vector<path_grant> path_grants;
    std::vector<library_projection> library_projections;
    std::vector<std::string> secret_handles;
    resource_limits limits;
    std::uint64_t policy_revision = 0;
    std::uint64_t expires_at_ms = 0;
    std::optional<container::refinement_plan_binding> refinement;
};

struct session_plan_v2 {
    std::uint8_t schema_version = 0;
    std::string runtime_id;
    std::string runtime_template_id;
    std::string adapter_command_digest;
    std::string sandbox_backend;
    std::string egress_policy_id;
    std::string tool_policy_id;
    std::vector<path_exposure_grant> path_grants;
    std::vector<library_projection> library_projections;
    std::vector<std::string> secret_handles;
    resource_limits limits;
    std::uint64_t policy_revision = 0;
    std::uint64_t expires_at_ms = 0;
    std::optional<container::refinement_plan_binding> refinement;
};

struct session_plan_header {
    std::uint8_t schema_version = 0;
};

} // namespace wire

namespace {

using session_plan_detail::codex_exec_managed_argument_offset;
using session_plan_detail::complete_limits;
using session_plan_detail::contains;
using session_plan_detail::launch_template_encoder;
using session_plan_detail::max_launch_fields;
using session_plan_detail::max_path_grants;
using session_plan_detail::parse_access;
using session_plan_detail::parse_backend;
using session_plan_detail::parse_materialization;
using session_plan_detail::valid_identifier;

constexpr glz::opts strict_read_options{.error_on_unknown_keys = true};
constexpr glz::opts header_read_options{.error_on_unknown_keys = false};
constexpr std::size_t max_library_projections = 128U;
constexpr std::size_t max_secret_handles = 32U;

template<auto Options, typename Value>
auto read_untrusted_json(Value& value, std::string_view json) -> glz::error_ctx {
    // Public plan methods accept arbitrary byte spans. Glaze's padded parser
    // requires mutable, resizable storage, which this local copy provides.
    std::string parse_buffer{json};
    return glz::read<Options>(value, parse_buffer);
}

using glove::detail::unique_fd;

auto valid_digest(std::string_view value) noexcept -> bool {
    return glove::detail::valid_hex_sha256(value);
}

template<typename Value, typename Projection>
auto canonical_unique(const std::vector<Value>& values, Projection projection) -> bool {
    for (std::size_t index = 0; index < values.size(); ++index) {
        const std::string_view current = projection(values[index]);
        if (!valid_identifier(current)) {
            return false;
        }
        if (index != 0 && projection(values[index - 1]) >= current) {
            return false;
        }
    }
    return true;
}

template<typename Plan>
auto validate_remote_constraints(const Plan& plan, sandbox_backend backend)
    -> std::expected<void, std::string> {
    if (backend != sandbox_backend::remote_linux_container) {
        return {};
    }
    if (!plan.secret_handles.empty()) {
        return std::unexpected(std::string{"remote runtimes do not accept secret handles"});
    }
    if (std::ranges::any_of(plan.path_grants, [](const auto& grant) {
            return grant.access == "direct_write" || grant.access == "retained_write";
        })) {
        return std::unexpected(
            std::string{"remote runtimes do not accept direct or retained writes"}
        );
    }
    return {};
}

auto parse_cleanup(std::string_view value) -> std::expected<path_cleanup_policy, std::string> {
    if (value == "remove") {
        return path_cleanup_policy::remove;
    }
    if (value == "retain") {
        return path_cleanup_policy::retain;
    }
    return std::unexpected(std::string{"unknown path cleanup policy"});
}

auto remaining_whole_seconds(std::uint64_t expires_at_ms, std::uint64_t now_ms) -> std::uint64_t {
    return (expires_at_ms - now_ms) / 1'000U;
}

auto validate_path_projection(
    const wire::session_plan& plan,
    const runtime_template_policy& runtime,
    const path_alias_registry& paths,
    std::uint64_t now_ms
) -> std::expected<void, std::string> {
    if (!canonical_unique(plan.path_grants, [](const auto& grant) -> std::string_view {
            return grant.alias;
        })) {
        return std::unexpected(std::string{"session path grants are not canonical"});
    }
    const auto remaining_ttl_ms = plan.expires_at_ms - now_ms;
    const auto remaining_ttl_secs =
        remaining_ttl_ms / 1'000U + static_cast<std::uint64_t>(remaining_ttl_ms % 1'000U != 0);
    for (const auto& grant : plan.path_grants) {
        if (!contains(runtime.allowed_path_aliases, grant.alias) ||
            grant.ttl_secs > remaining_ttl_secs) {
            return std::unexpected(std::string{"session path alias is not allowed for runtime"});
        }
        auto access = parse_access(grant.access);
        auto materialization = parse_materialization(grant.materialization);
        auto cleanup = parse_cleanup(grant.cleanup_policy);
        if (!access || !materialization || !cleanup) {
            return std::unexpected(std::string{"session path grant has unknown policy values"});
        }
        if (*access == path_access::retained_write) {
            return std::unexpected(
                std::string{"retained-write requires a versioned v2 exposure grant"}
            );
        }
        auto valid = paths.validate_plan(
            path_grant_plan_request{
                .grant =
                    path_grant_request{
                        .alias = grant.alias,
                        .access = *access,
                        .ttl_secs = grant.ttl_secs,
                        .max_bytes = grant.max_bytes,
                    },
                .materialization = *materialization,
                .cleanup_policy = *cleanup,
            }
        );
        if (!valid) {
            return std::unexpected(valid.error());
        }
    }
    return {};
}

auto validate_path_projection(
    const wire::session_plan_v2& plan,
    const runtime_template_policy& runtime,
    const path_exposure_registry* exposures,
    std::uint64_t now_ms
) -> std::expected<void, std::string> {
    if (exposures == nullptr) {
        return std::unexpected(std::string{"path exposure registry is unavailable"});
    }
    if (!canonical_unique(plan.path_grants, [](const auto& grant) -> std::string_view {
            return grant.exposure_id;
        })) {
        return std::unexpected(std::string{"session exposure grants are not canonical"});
    }
    const auto remaining_ttl_secs = remaining_whole_seconds(plan.expires_at_ms, now_ms);
    for (const auto& grant : plan.path_grants) {
        auto access = parse_access(grant.access);
        auto materialization = parse_materialization(grant.materialization);
        auto cleanup = parse_cleanup(grant.cleanup_policy);
        if (!access || !materialization || !cleanup || grant.ttl_secs > remaining_ttl_secs) {
            return std::unexpected(std::string{"session exposure grant is invalid"});
        }
        auto valid = exposures->validate_grant(
            path_exposure_grant{
                .exposure_id = grant.exposure_id,
                .generation = grant.generation,
                .scope_digest = grant.scope_digest,
                .access = *access,
                .materialization = *materialization,
                .max_bytes = grant.max_bytes,
                .ttl_secs = grant.ttl_secs,
                .cleanup_policy = *cleanup,
            },
            runtime.runtime_template_id,
            now_ms
        );
        if (!valid) {
            return std::unexpected(valid.error());
        }
    }
    return {};
}

auto plan_schema_version(std::string_view plan_json) -> result<std::uint8_t> {
    wire::session_plan_header header;
    if (const auto error = read_untrusted_json<header_read_options>(header, plan_json);
        error || header.schema_version == 0) {
        return std::unexpected(std::string{"invalid session plan schema"});
    }
    return header.schema_version;
}

auto common_v1_plan(const wire::session_plan_v2& plan) -> wire::session_plan {
    return wire::session_plan{
        .schema_version = 1,
        .runtime_id = plan.runtime_id,
        .runtime_template_id = plan.runtime_template_id,
        .adapter_command_digest = plan.adapter_command_digest,
        .sandbox_backend = plan.sandbox_backend,
        .egress_policy_id = plan.egress_policy_id,
        .tool_policy_id = plan.tool_policy_id,
        .path_grants = {},
        .library_projections = plan.library_projections,
        .secret_handles = plan.secret_handles,
        .limits = plan.limits,
        .policy_revision = plan.policy_revision,
        .expires_at_ms = plan.expires_at_ms,
        .refinement = plan.refinement,
    };
}

auto valid_refinement_projection(const container::refinement_projection_binding& projection)
    -> bool {
    return valid_identifier(projection.projection_id) && valid_digest(projection.content_digest) &&
           valid_identifier(projection.destination_alias);
}

auto validate_refinement_plan(
    const wire::session_plan& plan, const runtime_template_policy& runtime
) -> std::expected<void, std::string> {
    const bool refinement_runtime =
        plan.runtime_template_id == container::refinement_runtime_template_id;
    if (!refinement_runtime) {
        if (plan.refinement) {
            return std::unexpected(std::string{"refinement binding requires refinement-eval-v1"});
        }
        return {};
    }
    if (runtime.backend != sandbox_backend::linux_production || !plan.refinement ||
        plan.refinement->schema_version != 1 || !plan.path_grants.empty() ||
        !valid_refinement_projection(plan.refinement->fixture) ||
        !valid_refinement_projection(plan.refinement->base) ||
        !valid_refinement_projection(plan.refinement->candidate) ||
        !valid_digest(plan.refinement->matched_context_digest) ||
        plan.refinement->fixture.projection_id == plan.refinement->base.projection_id ||
        plan.refinement->fixture.projection_id == plan.refinement->candidate.projection_id ||
        plan.refinement->base.projection_id == plan.refinement->candidate.projection_id) {
        return std::unexpected(std::string{"invalid refinement evaluation binding"});
    }
    const auto& selected = plan.refinement->variant == container::refinement_variant::base
                               ? plan.refinement->base
                               : plan.refinement->candidate;
    if (plan.library_projections.size() != 2U) {
        return std::unexpected(
            std::string{"refinement evaluation requires fixture and selected skill projections"}
        );
    }
    const auto matches = [&](const container::refinement_projection_binding& expected) {
        return std::ranges::any_of(plan.library_projections, [&](const auto& actual) {
            return actual.projection_id == expected.projection_id &&
                   actual.content_digest == expected.content_digest &&
                   actual.destination_alias == expected.destination_alias;
        });
    };
    if (!matches(plan.refinement->fixture) || !matches(selected)) {
        return std::unexpected(
            std::string{"refinement projections do not match the execution binding"}
        );
    }
    return {};
}

auto refinement_plan_context_digest(const wire::session_plan& plan)
    -> std::expected<std::string, std::string> {
    if (!plan.refinement) {
        return std::unexpected(std::string{"refinement plan binding is unavailable"});
    }
    launch_template_encoder encoder;
    encoder.append_string("glove.refinement-plan-context");
    encoder.append_u8(1);
    encoder.append_string(plan.runtime_id);
    encoder.append_string(plan.runtime_template_id);
    encoder.append_string(plan.adapter_command_digest);
    encoder.append_string(plan.sandbox_backend);
    encoder.append_string(plan.egress_policy_id);
    encoder.append_string(plan.tool_policy_id);
    encoder.append_u32(static_cast<std::uint32_t>(plan.secret_handles.size()));
    for (const auto& handle : plan.secret_handles) {
        encoder.append_string(handle);
    }
    encoder.append_u64(plan.limits.cpu_time_ms);
    encoder.append_u64(plan.limits.memory_bytes);
    encoder.append_u32(plan.limits.pids);
    encoder.append_u64(plan.limits.wall_time_ms);
    encoder.append_u64(plan.limits.disk_bytes);
    encoder.append_u64(plan.limits.terminal_output_bytes);
    encoder.append_u64(plan.policy_revision);
    for (const auto& projection : {plan.refinement->base, plan.refinement->candidate}) {
        encoder.append_string(projection.projection_id);
        encoder.append_string(projection.content_digest);
        encoder.append_string(projection.destination_alias);
    }
    return container::sha256_hex(encoder.bytes());
}

auto validate_library_projection(
    const wire::session_plan& plan, const runtime_template_policy& runtime
) -> std::expected<void, std::string> {
    if (!canonical_unique(plan.library_projections, [](const auto& projection) -> std::string_view {
            return projection.projection_id;
        })) {
        return std::unexpected(std::string{"session library projections are not canonical"});
    }
    for (const auto& projection : plan.library_projections) {
        if (!valid_digest(projection.content_digest) ||
            !valid_identifier(projection.destination_alias) ||
            !contains(runtime.allowed_projection_destinations, projection.destination_alias)) {
            return std::unexpected(std::string{"session library projection is not authorized"});
        }
    }
    return {};
}

auto validate_secret_projection(const wire::session_plan& plan, const session_plan_policy& policy)
    -> std::expected<void, std::string> {
    if (!canonical_unique(
            plan.secret_handles, [](const auto& handle) -> std::string_view { return handle; }
        ) ||
        std::ranges::any_of(plan.secret_handles, [&](const auto& handle) {
            return !contains(policy.secret_handles, handle);
        })) {
        return std::unexpected(std::string{"session secret handles are not authorized"});
    }
    return {};
}

} // namespace

auto session_plan_validator::validate_json(std::string_view plan_json, std::uint64_t now_ms) const
    -> result<session_plan_validation> {
    auto schema = plan_schema_version(plan_json);
    if (!schema) {
        return std::unexpected(schema.error());
    }
    if (*schema == 2) {
        wire::session_plan_v2 plan;
        if (const auto error = read_untrusted_json<strict_read_options>(plan, plan_json);
            error || plan.schema_version != 2 || plan.path_grants.size() > max_path_grants) {
            return std::unexpected(std::string{"invalid session plan v2 schema"});
        }
        auto common_json = glz::write_json(common_v1_plan(plan));
        if (!common_json) {
            return std::unexpected(std::string{"session plan validation encoding failed"});
        }
        if (auto common = validate_json(*common_json, now_ms); !common) {
            return std::unexpected(common.error());
        }
        const auto runtime =
            std::ranges::find_if(policy_.runtime_templates, [&](const auto& candidate) {
                return candidate.runtime_template_id == plan.runtime_template_id;
            });
        if (runtime == policy_.runtime_templates.end()) {
            return std::unexpected(std::string{"session plan runtime projection is unavailable"});
        }
        if (auto remote = validate_remote_constraints(plan, runtime->backend); !remote) {
            return std::unexpected(remote.error());
        }
        if (auto paths = validate_path_projection(plan, *runtime, exposures_.get(), now_ms);
            !paths) {
            return std::unexpected(paths.error());
        }
        return session_plan_validation{
            .schema_version = 2,
            .policy_revision = policy_.revision,
        };
    }
    if (*schema != 1) {
        return std::unexpected(std::string{"unsupported session plan schema"});
    }
    wire::session_plan plan;
    if (const auto error = read_untrusted_json<strict_read_options>(plan, plan_json); error) {
        return std::unexpected(std::string{"invalid session plan schema"});
    }
    if (plan.schema_version != 1 || plan.policy_revision != policy_.revision ||
        plan.expires_at_ms <= now_ms || plan.expires_at_ms - now_ms > policy_.max_plan_ttl_ms) {
        return std::unexpected(std::string{"session plan version, revision, or expiry is invalid"});
    }
    if (!valid_identifier(plan.runtime_id) || !valid_identifier(plan.runtime_template_id) ||
        !valid_digest(plan.adapter_command_digest) || !valid_identifier(plan.egress_policy_id) ||
        !valid_identifier(plan.tool_policy_id) || !complete_limits(plan.limits)) {
        return std::unexpected(std::string{"session plan contains invalid authority identifiers"});
    }
    if (plan.path_grants.size() > max_path_grants ||
        plan.library_projections.size() > max_library_projections ||
        plan.secret_handles.size() > max_secret_handles) {
        return std::unexpected(std::string{"session plan collection exceeds its bound"});
    }

    const auto runtime_entry =
        std::ranges::find_if(policy_.runtime_templates, [&](const auto& runtime) {
            return runtime.runtime_template_id == plan.runtime_template_id;
        });
    auto backend = parse_backend(plan.sandbox_backend);
    if (runtime_entry == policy_.runtime_templates.end() || !backend ||
        runtime_entry->runtime_id != plan.runtime_id ||
        runtime_entry->adapter_command_digest != plan.adapter_command_digest ||
        runtime_entry->backend != *backend) {
        return std::unexpected(std::string{"session plan runtime projection is not authorized"});
    }
    if (auto remote = validate_remote_constraints(plan, *backend); !remote) {
        return std::unexpected(remote.error());
    }
    if (!contains(policy_.egress_policy_ids, plan.egress_policy_id) ||
        !contains(policy_.tool_policy_ids, plan.tool_policy_id) ||
        std::ranges::find(policy_.resource_profiles, plan.limits) ==
            policy_.resource_profiles.end()) {
        return std::unexpected(std::string{"session plan policy projection is not authorized"});
    }

    if (auto paths = validate_path_projection(plan, *runtime_entry, paths_, now_ms); !paths) {
        return std::unexpected(paths.error());
    }
    if (auto libraries = validate_library_projection(plan, *runtime_entry); !libraries) {
        return std::unexpected(libraries.error());
    }
    if (auto refinement = validate_refinement_plan(plan, *runtime_entry); !refinement) {
        return std::unexpected(refinement.error());
    }
    if (auto secrets = validate_secret_projection(plan, policy_); !secrets) {
        return std::unexpected(secrets.error());
    }

    return session_plan_validation{
        .schema_version = 1,
        .policy_revision = policy_.revision,
    };
}

auto session_plan_validator::canonicalize_json(
    std::string_view plan_json, std::uint64_t now_ms
) const -> result<validated_session_plan_document> {
    auto validation = validate_json(plan_json, now_ms);
    if (!validation) {
        return std::unexpected(validation.error());
    }
    if (validation->schema_version == 2) {
        wire::session_plan_v2 plan;
        if (const auto error = read_untrusted_json<strict_read_options>(plan, plan_json); error) {
            return std::unexpected(std::string{"invalid session plan v2 schema"});
        }
        auto canonical_json = glz::write_json(plan);
        if (!canonical_json) {
            return std::unexpected(std::string{"session plan canonical encoding failed"});
        }
        return validated_session_plan_document{
            .validation = *validation,
            .expires_at_ms = plan.expires_at_ms,
            .canonical_json = std::move(*canonical_json),
        };
    }
    wire::session_plan plan;
    if (const auto error = read_untrusted_json<strict_read_options>(plan, plan_json); error) {
        return std::unexpected(std::string{"invalid session plan schema"});
    }
    auto canonical_json = glz::write_json(plan);
    if (!canonical_json) {
        return std::unexpected(std::string{"session plan canonical encoding failed"});
    }
    return validated_session_plan_document{
        .validation = *validation,
        .expires_at_ms = plan.expires_at_ms,
        .canonical_json = std::move(*canonical_json),
    };
}

auto session_plan_validator::resolve_runtime_launch_json(
    std::string_view plan_json, std::uint64_t now_ms
) const -> result<runtime_launch_projection> {
    auto validation = validate_json(plan_json, now_ms);
    if (!validation) {
        return std::unexpected(validation.error());
    }
    wire::session_plan plan;
    if (validation->schema_version == 2) {
        wire::session_plan_v2 v2;
        if (const auto error = read_untrusted_json<strict_read_options>(v2, plan_json); error) {
            return std::unexpected(std::string{"invalid session plan v2 schema"});
        }
        plan = common_v1_plan(v2);
    } else if (
        const auto error = read_untrusted_json<strict_read_options>(plan, plan_json); error
    ) {
        return std::unexpected(std::string{"invalid session plan schema"});
    }
    const auto runtime =
        std::ranges::find_if(policy_.runtime_templates, [&](const auto& candidate) {
            return candidate.runtime_template_id == plan.runtime_template_id;
        });
    if (runtime == policy_.runtime_templates.end() || !runtime->launch) {
        return std::unexpected(std::string{"runtime launch template is unavailable"});
    }
    const runtime_launch_template launch = runtime->launch.value_or(runtime_launch_template{});
    auto executable = resolve_runtime_executable(launch);
    if (!executable) {
        return std::unexpected(executable.error());
    }
    std::vector<std::string> argv;
    const auto adapter = native_skill_runtime_adapter_for(runtime->runtime_id);
    if (adapter &&
        (adapter->managed_arguments.size() > max_launch_fields - launch.arguments.size() ||
         std::ranges::any_of(adapter->managed_arguments, [&](const auto& managed) {
             return std::ranges::find(launch.arguments, managed) != launch.arguments.end();
         }))) {
        return std::unexpected(
            std::string{"runtime launch conflicts with managed adapter arguments"}
        );
    }
    std::optional<std::size_t> managed_argument_offset;
    if (adapter && !adapter->managed_arguments.empty()) {
        auto offset = codex_exec_managed_argument_offset(*executable, launch.arguments);
        if (!offset) {
            return std::unexpected(offset.error());
        }
        managed_argument_offset = *offset;
    }
    argv.reserve(launch.arguments.size() + 1U + (adapter ? adapter->managed_arguments.size() : 0U));
    argv.push_back(std::move(*executable));
    argv.insert(argv.end(), launch.arguments.begin(), launch.arguments.end());
    if (adapter && managed_argument_offset) {
        argv.insert(
            argv.begin() + static_cast<std::ptrdiff_t>(*managed_argument_offset + 1U),
            adapter->managed_arguments.begin(),
            adapter->managed_arguments.end()
        );
    }
    std::vector<egress_target_policy> egress_targets;
    const auto egress = std::ranges::find_if(policy_.egress_policies, [&](const auto& candidate) {
        return candidate.policy_id == plan.egress_policy_id;
    });
    if (egress != policy_.egress_policies.end()) {
        egress_targets = egress->targets;
    } else if (plan.egress_policy_id != "no-network" && plan.egress_policy_id != "deny-all") {
        return std::unexpected(std::string{"runtime egress policy is unavailable"});
    }
    std::vector<secret_mount_policy> secret_mounts;
    secret_mounts.reserve(plan.secret_handles.size());
    for (const auto& handle : plan.secret_handles) {
        const auto secret = std::ranges::find_if(policy_.secret_mounts, [&](const auto& candidate) {
            return candidate.handle == handle && candidate.runtime_id == runtime->runtime_id;
        });
        if (secret == policy_.secret_mounts.end()) {
            return std::unexpected(std::string{"runtime secret broker is unavailable"});
        }
        secret_mounts.push_back(*secret);
    }
    std::optional<native_harness_adoption_identity> adoption;
    if (runtime->adoption) {
        auto resolved = resolve_native_harness_adoption(*runtime->adoption, runtime->runtime_id);
        if (!resolved) {
            return std::unexpected("resolve runtime adoption: " + resolved.error());
        }
        adoption = resolved->identity();
    }
    std::optional<container::refinement_execution_binding> refinement;
    if (plan.refinement) {
        auto plan_context = refinement_plan_context_digest(plan);
        if (!plan_context) {
            return std::unexpected(plan_context.error());
        }
        container::refinement_execution_binding execution;
        static_cast<container::refinement_plan_binding&>(execution) =
            container::refinement_plan_binding{
                .schema_version = plan.refinement->schema_version,
                .variant = plan.refinement->variant,
                .fixture = plan.refinement->fixture,
                .base = plan.refinement->base,
                .candidate = plan.refinement->candidate,
                .matched_context_digest = plan.refinement->matched_context_digest,
        };
        execution.plan_context_digest = std::move(*plan_context);
        refinement = std::move(execution);
    }
    return runtime_launch_projection{
        .validation = *validation,
        .runtime_id = runtime->runtime_id,
        .runtime_template_id = runtime->runtime_template_id,
        .adapter_command_digest = runtime->adapter_command_digest,
        .backend = runtime->backend,
        .argv = std::move(argv),
        .environment = launch.environment,
        .read_only_paths = launch.read_only_paths,
        .limits = plan.limits,
        .expires_at_ms = plan.expires_at_ms,
        .requires_direct_write_approval = std::ranges::any_of(
            plan.path_grants, [](const auto& grant) { return grant.access == "direct_write"; }
        ),
        .egress_policy_id = plan.egress_policy_id,
        .egress_targets = std::move(egress_targets),
        .secret_mounts = std::move(secret_mounts),
        .adoption = std::move(adoption),
        .refinement = std::move(refinement),
    };
}

auto session_plan_validator::resolve_native_harness_adoption_json(
    std::string_view plan_json, std::uint64_t now_ms
) const -> result<std::optional<resolved_native_harness_adoption>> {
    auto validation = validate_json(plan_json, now_ms);
    if (!validation) {
        return std::unexpected(validation.error());
    }
    wire::session_plan plan;
    if (validation->schema_version == 2) {
        wire::session_plan_v2 v2;
        if (const auto error = read_untrusted_json<strict_read_options>(v2, plan_json); error) {
            return std::unexpected(std::string{"invalid session plan v2 schema"});
        }
        plan = common_v1_plan(v2);
    } else if (
        const auto error = read_untrusted_json<strict_read_options>(plan, plan_json); error
    ) {
        return std::unexpected(std::string{"invalid session plan schema"});
    }
    const auto runtime =
        std::ranges::find_if(policy_.runtime_templates, [&](const auto& candidate) {
            return candidate.runtime_template_id == plan.runtime_template_id;
        });
    if (runtime == policy_.runtime_templates.end()) {
        return std::unexpected(std::string{"runtime template is unavailable"});
    }
    if (!runtime->adoption) {
        return std::optional<resolved_native_harness_adoption>{};
    }
    auto adoption = resolve_native_harness_adoption(*runtime->adoption, runtime->runtime_id);
    if (!adoption) {
        return std::unexpected("resolve runtime adoption: " + adoption.error());
    }
    return std::optional<resolved_native_harness_adoption>{std::move(*adoption)};
}

auto session_plan_validator::resolve_path_grants_json(
    std::string_view plan_json, std::uint64_t now_ms
) const -> result<std::vector<resolved_path_grant>> {
    auto validation = validate_json(plan_json, now_ms);
    if (!validation) {
        return std::unexpected(validation.error());
    }
    if (validation->schema_version == 2) {
        wire::session_plan_v2 plan;
        if (const auto error = read_untrusted_json<strict_read_options>(plan, plan_json);
            error || !exposures_) {
            return std::unexpected(std::string{"invalid session plan v2 path grants"});
        }
        std::vector<resolved_path_grant> resolved;
        resolved.reserve(plan.path_grants.size());
        for (const auto& grant : plan.path_grants) {
            auto access = parse_access(grant.access);
            auto materialization = parse_materialization(grant.materialization);
            auto cleanup = parse_cleanup(grant.cleanup_policy);
            if (!access || !materialization || !cleanup) {
                return std::unexpected(std::string{"session exposure grant is invalid"});
            }
            auto path = exposures_->resolve_grant(
                path_exposure_grant{
                    .exposure_id = grant.exposure_id,
                    .generation = grant.generation,
                    .scope_digest = grant.scope_digest,
                    .access = *access,
                    .materialization = *materialization,
                    .max_bytes = grant.max_bytes,
                    .ttl_secs = grant.ttl_secs,
                    .cleanup_policy = *cleanup,
                },
                plan.runtime_template_id,
                now_ms
            );
            if (!path) {
                return std::unexpected(path.error());
            }
            resolved.push_back(std::move(*path));
        }
        return resolved;
    }
    wire::session_plan plan;
    if (const auto error = read_untrusted_json<strict_read_options>(plan, plan_json); error) {
        return std::unexpected(std::string{"invalid session plan schema"});
    }
    std::vector<resolved_path_grant> resolved;
    resolved.reserve(plan.path_grants.size());
    for (const auto& grant : plan.path_grants) {
        auto access = parse_access(grant.access);
        if (!access) {
            return std::unexpected(access.error());
        }
        auto path = paths_.resolve(
            path_grant_request{
                .alias = grant.alias,
                .access = *access,
                .ttl_secs = grant.ttl_secs,
                .max_bytes = grant.max_bytes,
            }
        );
        if (!path) {
            return std::unexpected(path.error());
        }
        resolved.push_back(std::move(*path));
    }
    return resolved;
}

auto session_plan_validator::resolve_library_projections_json(
    std::string_view plan_json, std::uint64_t now_ms
) const -> result<std::vector<library_bundle_projection>> {
    auto validation = validate_json(plan_json, now_ms);
    if (!validation) {
        return std::unexpected(validation.error());
    }
    std::vector<library_bundle_projection> projections;
    std::vector<wire::library_projection> encoded;
    if (validation->schema_version == 2) {
        wire::session_plan_v2 plan;
        if (const auto error = read_untrusted_json<strict_read_options>(plan, plan_json); error) {
            return std::unexpected(std::string{"invalid session plan v2 schema"});
        }
        encoded = std::move(plan.library_projections);
    } else {
        wire::session_plan plan;
        if (const auto error = read_untrusted_json<strict_read_options>(plan, plan_json); error) {
            return std::unexpected(std::string{"invalid session plan schema"});
        }
        encoded = std::move(plan.library_projections);
    }
    projections.reserve(encoded.size());
    for (auto& projection : encoded) {
        projections.push_back({
            .projection_id = std::move(projection.projection_id),
            .content_digest = std::move(projection.content_digest),
            .destination_alias = std::move(projection.destination_alias),
        });
    }
    return projections;
}

auto session_plan_validator::resolve_library_projection_targets_json(
    std::string_view plan_json, std::uint64_t now_ms
) const -> result<std::vector<resolved_library_projection_target>> {
    auto projections = resolve_library_projections_json(plan_json, now_ms);
    if (!projections) {
        return std::unexpected(projections.error());
    }
    std::vector<resolved_library_projection_target> resolved;
    resolved.reserve(projections->size());
    for (auto& projection : *projections) {
        const auto destination = std::ranges::find_if(
            policy_.library_projection_destinations,
            [&](const auto& candidate) { return candidate.alias == projection.destination_alias; }
        );
        if (destination == policy_.library_projection_destinations.end()) {
            return std::unexpected(std::string{"library projection destination is unavailable"});
        }
        resolved.push_back({
            .projection = std::move(projection),
            .target_path = destination->target_path,
        });
    }
    return resolved;
}

auto session_plan_validator::refinement_plan_context_digest_json(
    std::string_view plan_json, std::uint64_t now_ms
) const -> result<std::string> {
    auto validation = validate_json(plan_json, now_ms);
    if (!validation) {
        return std::unexpected(validation.error());
    }
    wire::session_plan plan;
    if (validation->schema_version == 2) {
        wire::session_plan_v2 v2;
        if (const auto error = read_untrusted_json<strict_read_options>(v2, plan_json); error) {
            return std::unexpected(std::string{"invalid session plan v2 schema"});
        }
        plan = common_v1_plan(v2);
    } else if (
        const auto error = read_untrusted_json<strict_read_options>(plan, plan_json); error
    ) {
        return std::unexpected(std::string{"invalid session plan schema"});
    }
    return refinement_plan_context_digest(plan);
}

} // namespace glove::supervisor
