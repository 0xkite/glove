#include "glove/container/digest.hpp"
#include "glove/container/receipt_producer.hpp"
#include "glove/control/session_registry.hpp"
#include "glove/supervisor/library_bundle.hpp"
#include "glove/supervisor/path_alias.hpp"
#include "glove/supervisor/session_plan.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <numeric>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace {

constexpr std::size_t kSamples = 7;
constexpr std::size_t kSessionsPerSample = 20;
constexpr std::size_t kStatusLookupsPerSession = 200;
constexpr std::string_view kControllerDigest =
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
constexpr std::string_view kProfileDigest =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
constexpr std::string_view kLaunchDigest =
    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
constexpr std::string_view kAuditKey =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

class temp_dir {
public:
    temp_dir() {
        std::string pattern = "/tmp/glove-sr-bench-XXXXXX";
        if (char* created = ::mkdtemp(pattern.data()); created != nullptr) {
            root_ = created;
            (void)::chmod(root_.c_str(), 0700);
        }
    }

    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;

    ~temp_dir() {
        if (!root_.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(root_, ec);
        }
    }

    [[nodiscard]] auto root() const -> const std::filesystem::path& { return root_; }

private:
    std::filesystem::path root_;
};

auto build_launch_template() -> glove::supervisor::runtime_launch_template {
    return {
        .runtime_discovery = {},
        .executable_path = "/usr/bin/true",
        .executable_search_paths = {},
        .arguments = {"--version"},
        .environment = {"PATH=/usr/bin:/bin", "TERM=xterm-256color"},
        .read_only_paths = {},
    };
}

auto build_validator(const std::filesystem::path& source)
    -> glove::supervisor::result<glove::supervisor::session_plan_validator> {
    using namespace glove::supervisor;
    const auto launch = build_launch_template();
    const auto digest = runtime_launch_template_digest(launch).value_or("");
    auto paths = path_alias_registry::build({
        path_alias_policy{
            .alias = "workspace",
            .host_path = std::filesystem::canonical(source).string(),
            .target_path = "/workspace",
            .max_ttl_secs = 120,
            .access = {
                path_access_policy{
                    .access = path_access::ephemeral_write,
                    .materialization = path_materialization::copy,
                    .create_policy = path_create_policy::empty_directory,
                    .cleanup_policy = path_cleanup_policy::remove,
                    .max_bytes = 2'097'152,
                },
            },
        },
    });
    if (!paths) {
        return std::unexpected(paths.error());
    }
    return session_plan_validator::build(
        session_plan_policy{
            .revision = 7,
            .max_plan_ttl_ms = 120'000,
            .runtime_templates =
                {
                    runtime_template_policy{
                        .runtime_template_id = "codex-safe",
                        .runtime_id = "codex",
                        .adapter_command_digest = digest,
                        .backend = sandbox_backend::apple_container,
                        .allowed_path_aliases = {"workspace"},
                        .allowed_projection_destinations = {"libraries"},
                        .launch = launch,
                        .adoption = std::nullopt,
                    },
                },
            .library_projection_destinations =
                {
                    library_projection_destination_policy{
                        .alias = "libraries",
                        .target_path = "/opt/sage/library-bundles",
                    },
                },
            .resource_profiles =
                {
                    resource_limits{
                        .cpu_time_ms = 1'000,
                        .memory_bytes = 67'108'864,
                        .pids = 16,
                        .wall_time_ms = 2'000,
                        .disk_bytes = 2'097'152,
                        .terminal_output_bytes = 1'048'576,
                    },
                },
            .egress_policy_ids = {"no-network"},
            .tool_policy_ids = {"sage-readonly"},
            .secret_handles = {},
            .egress_policies = {},
            .secret_mounts = {},
        },
        std::move(*paths)
    );
}

auto build_managed_plan() -> std::string {
    const auto digest =
        glove::supervisor::runtime_launch_template_digest(build_launch_template()).value_or("");
    return R"({"schema_version":1,"runtime_id":"codex","runtime_template_id":"codex-safe","adapter_command_digest":")" +
           digest +
           R"(","sandbox_backend":"apple_container","egress_policy_id":"no-network","tool_policy_id":"sage-readonly","path_grants":[{"alias":"workspace","access":"ephemeral_write","materialization":"copy","max_bytes":1048576,"ttl_secs":60,"cleanup_policy":"remove"}],"library_projections":[],"secret_handles":[],"limits":{"cpu_time_ms":1000,"memory_bytes":67108864,"pids":16,"wall_time_ms":2000,"disk_bytes":2097152,"terminal_output_bytes":1048576},"policy_revision":7,"expires_at_ms":61000})";
}

} // namespace

auto main() -> int {
    using namespace glove::control;
    using namespace glove::container;

    temp_dir root;
    if (root.root().empty()) {
        std::fprintf(stderr, "failed to create temp directory\n");
        return 1;
    }
    const auto workspace = root.root() / "workspace";
    std::filesystem::create_directories(workspace);
    (void)::chmod(workspace.c_str(), 0700);

    auto validator = build_validator(workspace);
    if (!validator) {
        std::fprintf(stderr, "validator build failed: %s\n", validator.error().c_str());
        return 1;
    }
    auto shared_validator =
        std::make_shared<glove::supervisor::session_plan_validator>(std::move(*validator));

    const auto plan_json = build_managed_plan();
    auto validated = shared_validator->validate_json(plan_json, 1'000);
    if (!validated) {
        std::fprintf(stderr, "plan validation failed: %s\n", validated.error().c_str());
        return 1;
    }

    std::vector<double> lifecycle_ms;
    std::vector<double> lookup_ns;
    lifecycle_ms.reserve(kSamples);
    lookup_ns.reserve(kSamples);

    std::uint64_t oracle_records = 0;
    std::uint64_t oracle_checksum = 0;

    for (std::size_t sample = 0; sample < kSamples; ++sample) {
        const auto sample_dir = root.root() / ("sample-" + std::to_string(sample));
        std::filesystem::create_directories(sample_dir);
        (void)::chmod(sample_dir.c_str(), 0700);

        const auto key_path = sample_dir / "audit.key";
        {
            std::ofstream out{key_path, std::ios::binary | std::ios::trunc};
            out << kAuditKey;
        }
        (void)::chmod(key_path.c_str(), 0600);

        auto producer = receipt_audit_producer::initialize(
            receipt_audit_producer_config{
                .key_path = key_path,
                .journal_path = sample_dir / "receipts.log",
                .max_journal_bytes = 8U * 1024U * 1024U,
            }
        );
        if (!producer) {
            std::fprintf(stderr, "producer failed: %s\n", producer.error().c_str());
            return 1;
        }
        if (auto ack = (*producer)->acknowledge_bootstrap((*producer)->anchor()); !ack) {
            std::fprintf(stderr, "bootstrap ack failed: %s\n", ack.error().c_str());
            return 1;
        }
        auto registry = session_registry::open_or_create(
            sample_dir / "sessions.log", shared_validator, nullptr, 16U * 1024U * 1024U
        );
        if (!registry) {
            std::fprintf(stderr, "registry failed: %s\n", registry.error().message.c_str());
            return 1;
        }

        const auto t0 = std::chrono::steady_clock::now();
        for (std::size_t i = 0; i < kSessionsPerSample; ++i) {
            const auto sid = "sess-" + std::to_string(i);
            const auto auth_id = "auth-" + std::to_string(i);
            const auto inst_id = "inst-" + std::to_string(i);

            auto created =
                (*registry)->create(sid, kControllerDigest, plan_json, "c-" + sid, 1'000);
            if (!created) {
                std::fprintf(stderr, "create failed: %s\n", created.error().message.c_str());
                return 1;
            }
            // Idempotent create replay
            auto replayed =
                (*registry)->create(sid, kControllerDigest, plan_json, "c-" + sid, 1'000);
            if (!replayed) {
                return 1;
            }
            auto reserved = (*registry)->reserve_start(
                session_start_authorization{
                    .schema_version = 1,
                    .authorization_id = auth_id,
                    .session_id = sid,
                    .controller_plan_digest = std::string{kControllerDigest},
                    .plan_content_digest = created->plan_content_digest,
                    .approved_at_ms = 1'000,
                    .expires_at_ms = 60'000,
                },
                "r-" + sid,
                1'000
            );
            if (!reserved) {
                return 1;
            }
            auto reservation =
                (*producer)->reserve_terminal(sid, kControllerDigest, kProfileDigest);
            if (!reservation) {
                return 1;
            }
            const managed_runtime_recovery_identity rt_id{
                .schema_version = 1,
                .backend = "apple_container",
                .instance_id = inst_id,
                .launch_identity_digest = std::string{kLaunchDigest},
            };
            auto starting = (*registry)->mark_managed_starting(
                managed_session_execution_binding{
                    .schema_version = 1,
                    .session_id = sid,
                    .controller_plan_digest = std::string{kControllerDigest},
                    .plan_content_digest = created->plan_content_digest,
                    .authorization_id = auth_id,
                    .profile_digest = std::string{kProfileDigest},
                    .runtime_identity = rt_id,
                },
                *reservation,
                "ms-" + sid,
                1'100
            );
            if (!starting) {
                return 1;
            }
            const managed_session_running_commitment run_commit{
                .schema_version = 1,
                .session_id = sid,
                .controller_plan_digest = std::string{kControllerDigest},
                .plan_content_digest = created->plan_content_digest,
                .authorization_id = auth_id,
                .profile_digest = std::string{kProfileDigest},
                .runtime_identity = rt_id,
            };
            auto running =
                (*registry)->mark_managed_running(run_commit, *reservation, "mr-" + sid, 1'200);
            if (!running) {
                return 1;
            }
            auto stopping = (*registry)->mark_managed_stopping(run_commit, "mp-" + sid, 1'300);
            if (!stopping) {
                return 1;
            }
            auto failed = (*registry)->mark_managed_failed(
                session_failure_commitment{
                    .schema_version = 1,
                    .session_id = sid,
                    .controller_plan_digest = std::string{kControllerDigest},
                    .plan_content_digest = created->plan_content_digest,
                    .authorization_id = auth_id,
                    .profile_digest = std::string{kProfileDigest},
                    .code = session_failure_code::supervisor_error,
                },
                "mf-" + sid,
                1'400
            );
            if (!failed) {
                return 1;
            }
            oracle_checksum += static_cast<std::uint64_t>(failed->failed_at_ms);
        }
        const auto t1 = std::chrono::steady_clock::now();
        lifecycle_ms.push_back(std::chrono::duration<double, std::milli>{t1 - t0}.count());

        const auto l0 = std::chrono::steady_clock::now();
        for (std::size_t i = 0; i < kSessionsPerSample; ++i) {
            const auto sid = "sess-" + std::to_string(i);
            for (std::size_t r = 0; r < kStatusLookupsPerSession; ++r) {
                auto st = (*registry)->status(sid);
                if (!st || st->state != session_state::failed) {
                    return 1;
                }
                oracle_checksum += static_cast<std::uint64_t>(st->policy_revision);
            }
        }
        const auto l1 = std::chrono::steady_clock::now();
        lookup_ns.push_back(
            std::chrono::duration<double, std::nano>{l1 - l0}.count() /
            static_cast<double>(kSessionsPerSample * kStatusLookupsPerSession)
        );

        oracle_records += (*registry)->record_count();
    }

    auto summarize = [](const std::vector<double>& v) {
        const double mean =
            std::accumulate(v.begin(), v.end(), 0.0) / static_cast<double>(v.size());
        double sq = 0.0;
        for (double x : v) {
            sq += (x - mean) * (x - mean);
        }
        const double stdev = std::sqrt(sq / static_cast<double>(v.size() - 1U));
        return std::pair{mean, stdev};
    };

    const auto [life_mean, life_sd] = summarize(lifecycle_ms);
    const auto [look_mean, look_sd] = summarize(lookup_ns);
    std::printf(
        "{\"benchmark\":\"control.session_registry.managed_lifecycle\","
        "\"lifecycle_ms_mean\":%.3f,\"lifecycle_ms_stddev\":%.3f,"
        "\"lookup_ns_mean\":%.2f,\"lookup_ns_stddev\":%.2f,"
        "\"oracle_records\":%llu,\"oracle_checksum\":%llu}\n",
        life_mean,
        life_sd,
        look_mean,
        look_sd,
        static_cast<unsigned long long>(oracle_records),
        static_cast<unsigned long long>(oracle_checksum)
    );
    return 0;
}
