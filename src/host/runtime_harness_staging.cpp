#include "glove/detail/symlink_acl.hpp"
#include "glove/host/runtime_policy.hpp"
#include "glove/supervisor/native_skill_runtime_adapter.hpp"

#include "runtime_harness_staging_detail.hpp"
#include "runtime_snapshot.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <ranges>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace glove::host {

using snapshot::closure_launch_is_trusted;
using snapshot::derive_runtime_dependency_closure;
using snapshot::ensure_protected_directory;
using snapshot::materialize_runtime_snapshot;
using snapshot::path_within;
using snapshot::plan_runtime_snapshot;
using snapshot::planned_runtime_snapshot;
using snapshot::runtime_dependency_closure;
using snapshot::system_error;

auto detect_runtime_harnesses(const std::vector<std::filesystem::path>& executable_search_paths)
    -> std::vector<detected_runtime_harness> {
    std::vector<detected_runtime_harness> detected;
    for (const auto& adapter : supervisor::native_skill_runtime_adapters()) {
        std::filesystem::path source_entry;
        std::string diagnostic =
            "expected executable '" + adapter.executable_name + "' was not found";
        for (const auto& root : executable_search_paths) {
            if (!root.is_absolute()) {
                diagnostic = "harness search path must be absolute";
                continue;
            }
            const auto candidate = (root / adapter.executable_name).lexically_normal();
            std::error_code error;
            const auto resolved = std::filesystem::canonical(candidate, error);
            const auto status =
                error ? std::filesystem::file_status{} : std::filesystem::status(resolved, error);
            const auto executable_bits = std::filesystem::perms::owner_exec |
                                         std::filesystem::perms::group_exec |
                                         std::filesystem::perms::others_exec;
            if (!error && std::filesystem::is_regular_file(status) &&
                (status.permissions() & executable_bits) != std::filesystem::perms::none) {
                // Setup discovery is not launch authorization. Preserve the
                // explicit adapter-named entry so staging can derive and copy
                // its package/interpreter topology before launch trust runs.
                source_entry = candidate;
                diagnostic.clear();
                break;
            }
        }
        detected.push_back({
            .runtime_id = adapter.runtime_id,
            .executable_name = adapter.executable_name,
            .available = !source_entry.empty(),
            .resolved_executable = std::move(source_entry),
            .diagnostic = std::move(diagnostic),
        });
    }
    return detected;
}

namespace detail {

auto stage_runtime_harness_impl(
    const runtime_harness_stage_options& options, bool allow_dependency_commands
) -> result<staged_runtime_harness> {
    const auto adapter = supervisor::native_skill_runtime_adapter_for(options.runtime_id);
    if (!adapter) {
        return std::unexpected("unsupported runtime adapter: " + options.runtime_id);
    }
    std::string adoption_manifest_digest;
    if (adapter->adoption_manifest) {
        auto manifest = supervisor::native_harness_adoption_manifest_digest(*adapter);
        if (!manifest) {
            return std::unexpected(manifest.error());
        }
        adoption_manifest_digest = std::move(*manifest);
    }
    if (options.source_exclusions.size() > 64U ||
        (!options.source_exclusions.empty() && options.runtime_id != "pi")) {
        return std::unexpected(std::string{"source exclusions require bounded Pi staging"});
    }
    for (const auto& path : options.source_exclusions) {
        const auto& bytes = path.native();
        if (bytes.empty() || bytes.size() > 4096U || bytes.contains('\0') || !path.is_absolute() ||
            path.lexically_normal() != path || path == path.root_path()) {
            return std::unexpected(std::string{"Pi source exclusion path is invalid"});
        }
    }
    if (options.runtime_id == "pi") {
        for (const auto& path : {options.source_executable, options.protected_directory}) {
            const auto& bytes = path.native();
            if (bytes.empty() || bytes.size() > 4096U || bytes.find('\0') != std::string::npos ||
                !path.is_absolute() || path.lexically_normal() != path ||
                path == path.root_path()) {
                return std::unexpected(
                    std::string{"Pi staging paths must be bounded normalized absolute paths"}
                );
            }
        }
    }
    if (!options.source_executable.is_absolute()) {
        return std::unexpected(std::string{"source executable path must be absolute"});
    }
    std::error_code error;
    const auto source = std::filesystem::canonical(options.source_executable, error);
    if (error) {
        return std::unexpected("canonicalize source executable: " + error.message());
    }
    const auto source_status = std::filesystem::status(source, error);
    if (error || !std::filesystem::is_regular_file(source_status)) {
        return std::unexpected(std::string{"source executable must be a regular file"});
    }
    const auto executable_bits = std::filesystem::perms::owner_exec |
                                 std::filesystem::perms::group_exec |
                                 std::filesystem::perms::others_exec;
    if ((source_status.permissions() & executable_bits) == std::filesystem::perms::none) {
        return std::unexpected(std::string{"source executable is not executable"});
    }
    if (options.protected_directory.empty() || !options.protected_directory.is_absolute()) {
        return std::unexpected(std::string{"protected harness directory must be absolute"});
    }
    auto directory = std::filesystem::weakly_canonical(options.protected_directory, error);
    if (error) {
        return std::unexpected("canonicalize protected harness directory: " + error.message());
    }
    const auto entry_point = directory / adapter->executable_name;
    auto dependency_closure = derive_runtime_dependency_closure(
        options.source_executable, source, allow_dependency_commands
    );
    if (!dependency_closure) {
        return std::unexpected(dependency_closure.error());
    }
    if (options.runtime_id == "pi") {
        if (auto valid = snapshot::validate_pi_source_closure(
                options.source_executable,
                source,
                *dependency_closure,
                directory,
                options.source_exclusions
            );
            !valid) {
            return std::unexpected(valid.error());
        }
    }
    std::optional<planned_runtime_snapshot> snapshot;
    if ((adapter->adoption_manifest && adapter->adoption_manifest->require_snapshot) ||
        !closure_launch_is_trusted(*dependency_closure)) {
        auto planned = plan_runtime_snapshot(directory, source, *dependency_closure);
        if (!planned) {
            return std::unexpected("derive protected runtime snapshot: " + planned.error());
        }
        snapshot = std::move(*planned);
    }
    const auto expected_entry_target = snapshot ? snapshot->mapped_source : source;
    const auto& launch_closure = snapshot ? snapshot->closure : *dependency_closure;

    struct alias_directory {
        int fd = -1;
        alias_directory() = default;
        alias_directory(const alias_directory&) = delete;
        auto operator=(const alias_directory&) -> alias_directory& = delete;

        ~alias_directory() {
            if (fd >= 0) {
                (void)::close(fd);
            }
        }
    } alias_store;

    const auto check_alias_store = [&]() -> result<void> {
        struct stat opened{}, named{};
        if (alias_store.fd < 0 || ::fstat(alias_store.fd, &opened) != 0 ||
            ::lstat(directory.c_str(), &named) != 0 || !S_ISDIR(opened.st_mode) ||
            !S_ISDIR(named.st_mode) || opened.st_dev != named.st_dev ||
            opened.st_ino != named.st_ino || opened.st_uid != ::geteuid() ||
            named.st_uid != opened.st_uid || opened.st_gid != named.st_gid ||
            opened.st_mode != named.st_mode || (opened.st_mode & 07777U) != 0700U ||
            opened.st_nlink == 0 || opened.st_nlink != named.st_nlink) {
            return std::unexpected(std::string{"Pi discovery alias store binding changed"});
        }
        return glove::detail::check_descriptor_acl(
            alias_store.fd, glove::detail::acl_scope::owner_private
        );
    };
    const auto pin_alias_store = [&]() -> result<void> {
        if (alias_store.fd < 0) {
            alias_store.fd = ::open(
                directory.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
            );
        }
        return check_alias_store();
    };
    struct stat existing{};
    std::optional<struct stat> new_pi_entry;
    bool entry_exists = false;
    bool entry_requires_update = false;
    const auto check_alias_binding = [&]() -> result<void> {
        if (auto checked = check_alias_store(); !checked) {
            return checked;
        }
        if (entry_exists) {
            return glove::detail::check_symlink_acl_at(
                alias_store.fd, adapter->executable_name, existing
            );
        }
        struct stat unexpected{};
        if (::fstatat(
                alias_store.fd, adapter->executable_name.c_str(), &unexpected, AT_SYMLINK_NOFOLLOW
            ) == 0 ||
            errno != ENOENT) {
            return std::unexpected(std::string{"Pi discovery alias appeared before publication"});
        }
        return {};
    };
    if (::lstat(entry_point.c_str(), &existing) == 0) {
        if (options.runtime_id == "pi") {
            if (!S_ISLNK(existing.st_mode) || existing.st_uid != ::geteuid() ||
                existing.st_nlink != 1 || (existing.st_mode & (S_ISUID | S_ISGID | S_ISVTX)) != 0) {
                return std::unexpected(std::string{"unsafe existing Pi discovery alias"});
            }
            // Reject the existing alias before materializing even a new snapshot.
            // Its inode lies outside the immutable payload tree's admission walk.
            if (auto prepared = ensure_protected_directory(directory, true); !prepared) {
                return std::unexpected(prepared.error());
            }
            if (auto pinned = pin_alias_store(); !pinned) {
                return std::unexpected(pinned.error());
            }
            if (auto checked = glove::detail::check_symlink_acl_at(
                    alias_store.fd, adapter->executable_name, existing
                );
                !checked) {
                return std::unexpected(checked.error());
            }
        }
        const auto resolved = std::filesystem::canonical(entry_point, error);
        if (!error && resolved == expected_entry_target) {
            entry_exists = true;
        } else if (
            !error && S_ISLNK(existing.st_mode) && existing.st_uid == ::geteuid() &&
            path_within(resolved, directory / "snapshots")
        ) {
            // A prior setup revision may point at an older immutable snapshot.
            // Only that exact managed topology is replaceable; arbitrary files,
            // directories, and links outside this adapter's snapshot store
            // remain protected from overwrite.
            entry_exists = true;
            entry_requires_update = true;
        } else {
            return std::unexpected(
                "refusing to overwrite existing harness entry point: " + entry_point.string()
            );
        }
    } else if (errno != ENOENT) {
        return std::unexpected(system_error("inspect harness entry point"));
    }
    bool changed = false;
    if (!options.dry_run) {
        if (auto prepared = ensure_protected_directory(directory, options.runtime_id == "pi");
            !prepared) {
            return std::unexpected(prepared.error());
        }
        if (options.runtime_id == "pi") {
            if (auto pinned = pin_alias_store(); !pinned) {
                return std::unexpected(pinned.error());
            }
            if (auto checked = check_alias_binding(); !checked) {
                return std::unexpected(checked.error());
            }
        }
        if (snapshot) {
            if (options.runtime_id == "pi") {
                if (auto valid = snapshot::validate_pi_source_closure(
                        options.source_executable,
                        source,
                        *dependency_closure,
                        directory,
                        options.source_exclusions
                    );
                    !valid) {
                    return std::unexpected(valid.error());
                }
            }
            auto materialized = materialize_runtime_snapshot(*snapshot);
            if (!materialized) {
                return std::unexpected(materialized.error());
            }
            changed = *materialized;
        }
        if (!entry_exists || entry_requires_update) {
            const auto staged_entry = directory / ("." + adapter->executable_name + ".next-" +
                                                   std::to_string(::getpid()));
            if (options.runtime_id == "pi") {
                if (auto checked = check_alias_binding(); !checked) {
                    return std::unexpected(checked.error());
                }
                const auto next_name = staged_entry.filename().string();
                if (::symlinkat(expected_entry_target.c_str(), alias_store.fd, next_name.c_str()) !=
                    0) {
                    return std::unexpected(system_error("stage protected Pi discovery alias"));
                }
                struct stat created{};
                if (::fstatat(alias_store.fd, next_name.c_str(), &created, AT_SYMLINK_NOFOLLOW) !=
                    0) {
                    return std::unexpected(
                        std::string{"cannot pin new Pi discovery alias; staged alias retained"}
                    );
                }
                if (auto checked = glove::detail::check_symlink_acl_at(
                        alias_store.fd, next_name, created, glove::detail::acl_scope::owner_private
                    );
                    !checked) {
                    return std::unexpected(checked.error() + "; staged alias retained");
                }
                if (auto checked = check_alias_binding(); !checked) {
                    return std::unexpected(checked.error() + "; staged alias retained");
                }
                if (::renameat(
                        alias_store.fd,
                        next_name.c_str(),
                        alias_store.fd,
                        adapter->executable_name.c_str()
                    ) != 0) {
                    const auto message = system_error("activate protected Pi discovery alias");
                    if (auto checked =
                            glove::detail::check_symlink_acl_at(alias_store.fd, next_name, created);
                        !checked) {
                        return std::unexpected(
                            message + "; staged alias cleanup refused: " + checked.error()
                        );
                    }
                    if (::unlinkat(alias_store.fd, next_name.c_str(), 0) != 0) {
                        return std::unexpected(
                            message +
                            "; staged alias cleanup failed: " + system_error("unlink alias")
                        );
                    }
                    return std::unexpected(message);
                }
                struct stat published{};
                if (::fstatat(
                        alias_store.fd,
                        adapter->executable_name.c_str(),
                        &published,
                        AT_SYMLINK_NOFOLLOW
                    ) != 0 ||
                    published.st_dev != created.st_dev || published.st_ino != created.st_ino ||
                    published.st_uid != created.st_uid || published.st_gid != created.st_gid ||
                    published.st_mode != created.st_mode ||
                    published.st_nlink != created.st_nlink ||
                    published.st_size != created.st_size) {
                    return std::unexpected(
                        std::string{"published Pi discovery alias binding changed"}
                    );
                }
                if (auto checked = glove::detail::check_symlink_acl_at(
                        alias_store.fd, adapter->executable_name, published
                    );
                    !checked) {
                    return std::unexpected(checked.error());
                }
                new_pi_entry = published;
            } else {
                if (::symlink(expected_entry_target.c_str(), staged_entry.c_str()) != 0) {
                    return std::unexpected(system_error("stage protected harness entry point"));
                }
                if (::rename(staged_entry.c_str(), entry_point.c_str()) != 0) {
                    const auto message = system_error("activate protected harness entry point");
                    (void)::unlink(staged_entry.c_str());
                    return std::unexpected(message);
                }
            }
            if (options.runtime_id == "pi") {
                if (auto checked = check_alias_store(); !checked) {
                    return std::unexpected(checked.error());
                }
                if (::fsync(alias_store.fd) != 0) {
                    return std::unexpected(system_error("sync protected Pi discovery alias"));
                }
            } else {
                const int directory_fd =
                    ::open(directory.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
                if (directory_fd < 0 || ::fsync(directory_fd) != 0) {
                    const auto message = system_error("sync protected harness entry point");
                    if (directory_fd >= 0) {
                        (void)::close(directory_fd);
                    }
                    return std::unexpected(message);
                }
                (void)::close(directory_fd);
            }
            changed = true;
        }
        supervisor::runtime_launch_template launch{
            .runtime_discovery = options.runtime_id,
            .executable_path = {},
            .executable_search_paths = {directory.string()},
            .arguments = {},
            .environment = {},
            .read_only_paths = {},
        };
        auto resolved = supervisor::resolve_runtime_executable(launch);
        if (!resolved || std::filesystem::path{*resolved} != expected_entry_target) {
            const auto message =
                resolved ? std::string{"staged entry point resolved to an unexpected executable"}
                         : resolved.error();
            if (!entry_exists && options.runtime_id == "pi") {
                if (auto checked = check_alias_store(); !checked) {
                    return std::unexpected(message + "; alias cleanup refused: " + checked.error());
                }
                if (!new_pi_entry) {
                    return std::unexpected(message + "; alias cleanup ownership unknown");
                }
                if (auto checked = glove::detail::check_symlink_acl_at(
                        alias_store.fd, adapter->executable_name, *new_pi_entry
                    );
                    !checked) {
                    return std::unexpected(message + "; alias cleanup refused: " + checked.error());
                }
                if (::unlinkat(alias_store.fd, adapter->executable_name.c_str(), 0) != 0) {
                    return std::unexpected(
                        message + "; alias cleanup failed: " + system_error("unlink alias")
                    );
                }
            } else if (!entry_exists) {
                (void)::unlink(entry_point.c_str());
            }
            return std::unexpected(message);
        }
    }
    staged_runtime_harness staged{
        .runtime_id = options.runtime_id,
        .executable_name = adapter->executable_name,
        .source_executable = options.source_executable.lexically_normal(),
        .canonical_source_executable = source,
        .source_launch_executable = dependency_closure->executable,
        .source_read_only_paths = dependency_closure->read_only_paths,
        .protected_entry_point = entry_point,
        .launch_executable = launch_closure.executable,
        .launch_arguments = launch_closure.arguments,
        .read_only_paths = launch_closure.read_only_paths,
        .snapshot_digest = snapshot ? snapshot->digest : std::string{},
        .adoption_manifest_digest = std::move(adoption_manifest_digest),
        .snapshot_logical_bytes = snapshot ? snapshot->logical_bytes : 0,
        .snapshot_entries = snapshot ? snapshot->entries : 0,
        .changed = changed,
    };
    if (options.runtime_id == "pi" && !options.dry_run) {
        if (auto checked =
                detail::validate_pi_runtime_with_exclusions(staged, options.source_exclusions);
            !checked) {
            return std::unexpected(checked.error());
        }
    }
    return staged;
}

} // namespace detail

auto stage_runtime_harness(const runtime_harness_stage_options& options)
    -> result<staged_runtime_harness> {
    return detail::stage_runtime_harness_impl(options, !options.dry_run);
}

} // namespace glove::host
